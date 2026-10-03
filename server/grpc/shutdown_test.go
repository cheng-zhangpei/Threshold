package grpc

import (
	"context"
	"net"
	"testing"
	"time"

	"Threshold/pkg/proto/pb"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type heldStream struct {
	pb.UnimplementedSecurityProxyServer
	started chan struct{}
	release chan struct{}
}

func (h *heldStream) ProxyStream(stream pb.SecurityProxy_ProxyStreamServer) error {
	close(h.started)
	if h.release != nil {
		<-h.release
	} else {
		<-stream.Context().Done()
	}
	return stream.Context().Err()
}

func TestGracefulStopForcesLongStreamAfterBudget(t *testing.T) {
	for _, ignoresCancellation := range []bool{false, true} {
		t.Run(map[bool]string{false: "cooperative", true: "ignores-cancellation"}[ignoresCancellation], func(t *testing.T) { testDrainBudget(t, ignoresCancellation) })
	}
}

func testDrainBudget(t *testing.T, ignoresCancellation bool) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	raw := googlegrpc.NewServer()
	defer raw.Stop()
	h := &heldStream{started: make(chan struct{})}
	if ignoresCancellation {
		h.release = make(chan struct{})
		defer close(h.release)
	}
	pb.RegisterSecurityProxyServer(raw, h)
	go raw.Serve(l)
	conn, err := googlegrpc.NewClient(l.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := pb.NewSecurityProxyClient(conn).ProxyStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&pb.ProxyRequest{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.started:
	case <-ctx.Done():
		t.Fatal("stream did not start")
	}
	s := &Server{grpcServer: raw}
	begin := time.Now()
	s.gracefulStopWithin(50 * time.Millisecond)
	if elapsed := time.Since(begin); elapsed < 40*time.Millisecond || elapsed > time.Second {
		t.Fatal("drain budget not respected", elapsed)
	}
	if _, err := stream.Recv(); err == nil {
		t.Fatal("held stream survived forced stop")
	}
}
