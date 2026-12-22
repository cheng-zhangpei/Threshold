package main

import (
	"Threshold/controlplane/discovery"
	"Threshold/pkg/proto/pb"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func listenTest(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestConnectionBudget(t *testing.T) {
	l, s := (discoveryLimits{1, 1, time.Minute, time.Second}).server(listenTest(t), discovery.NewHub(), grpc.Creds(insecure.NewCredentials()))
	defer s.Stop()
	defer l.Close()
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dial()
	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	// 第二次 TCP Dial 可以进入内核 backlog，但不能占用第二个应用层连接。
	dial()
	accepted := make(chan error, 1)
	go func() {
		c, e := l.Accept()
		if e == nil {
			c.Close()
		}
		accepted <- e
	}()
	select {
	case <-accepted:
		t.Fatal("accepted beyond capacity")
	case <-time.After(100 * time.Millisecond):
	}
	first.Close()
	select {
	case e := <-accepted:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slot leaked")
	}
}

// 模拟客户端到服务端的单向断网。TCP 仍开着，客户端收到了 PING，
// 但发出的 ACK 不再抵达服务端，不能靠主动 Close 让用例通过。
type silentConn struct {
	net.Conn
	silent *atomic.Bool
}

func (c silentConn) Write(b []byte) (int, error) {
	if c.silent.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func TestWatchLimitAndKeepaliveRelease(t *testing.T) {
	hub := discovery.NewHub()
	if err := hub.Replace([]discovery.Endpoint{{ID: 1, Address: "gateway:8443"}}); err != nil {
		t.Fatal(err)
	}
	l, s := (discoveryLimits{2, 1, time.Second, time.Second}).server(listenTest(t), hub, grpc.Creds(insecure.NewCredentials()))
	defer s.Stop()
	go s.Serve(l)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var silent atomic.Bool
	client := func(opts ...grpc.DialOption) pb.GatewayDiscoveryClient {
		c, err := grpc.NewClient("passthrough:///"+l.Addr().String(), append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return pb.NewGatewayDiscoveryClient(c)
	}
	a := client(grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return silentConn{conn, &silent}, nil
	}))
	b := client()
	watch := func(c pb.GatewayDiscoveryClient) pb.GatewayDiscovery_WatchClient {
		st, err := c.Watch(ctx, &pb.WatchGatewaysRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	first := watch(a)
	if _, err := first.Recv(); err != nil {
		t.Fatal(err)
	}
	if _, err := watch(b).Recv(); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected subscription rejection: %v", err)
	}
	silent.Store(true)
	if _, err := first.Recv(); err == nil || ctx.Err() != nil {
		t.Fatalf("keepalive did not reclaim connection: %v", err)
	}
	for {
		_, err := watch(b).Recv()
		if err == nil {
			return
		}
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
