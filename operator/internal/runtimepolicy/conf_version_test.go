package runtimepolicy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"Threshold/operator/internal/lifecycle"
	"Threshold/pkg/proto/pb"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type versionServer struct {
	pb.UnimplementedClusterControlServer
	reads, writes atomic.Int32
}

func (s *versionServer) TransferLeader(_ context.Context, r *pb.ClusterTransferRequest) (*pb.ClusterTransferResponse, error) {
	if r.Token != "test-token" || r.ExpectedLeader != 1 || r.TargetId != 2 || r.ExpectedConfVersion == nil || *r.ExpectedConfVersion != 11 {
		return &pb.ClusterTransferResponse{Reason: "invalid transfer preconditions"}, nil
	}
	return &pb.ClusterTransferResponse{Accepted: true}, nil
}

func (s *versionServer) GetMembership(context.Context, *pb.ClusterMembershipRequest) (*pb.ClusterMembershipResponse, error) {
	s.reads.Add(1)
	v := uint64(10)
	if s.writes.Load() > 0 {
		v = 11
	}
	return &pb.ClusterMembershipResponse{ConfVersion: &v}, nil
}
func (s *versionServer) ChangeMember(_ context.Context, r *pb.ClusterMemberRequest) (*pb.ClusterMemberResponse, error) {
	s.writes.Add(1)
	if r.ExpectedConfVersion == nil {
		return nil, errors.New("missing version")
	}
	if *r.ExpectedConfVersion != 11 {
		return &pb.ClusterMemberResponse{Code: "conf_version_conflict"}, nil
	}
	return &pb.ClusterMemberResponse{Success: true, ConfVersion: 12}, nil
}

func TestMembershipConflictRefreshesInsteadOfBlindRetry(t *testing.T) {
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	handler := &versionServer{}
	pb.RegisterClusterControlServer(server, handler)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///test", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	s := &membershipSession{&grpcSession{conn: conn, token: "test-token"}}
	ctx := context.Background()
	view, err := s.View(ctx)
	if err != nil || view.ConfVersion != 10 {
		t.Fatal(view, err)
	}
	err = s.Change(ctx, "same-action", lifecycle.Add, 4, "peer:7001", view.ConfVersion)
	var pending lifecycle.Pending
	if !errors.As(err, &pending) || handler.writes.Load() != 1 {
		t.Fatal("conflict did not end old plan", err)
	}
	// 模拟下一轮重新查询，再把新视图交给 Plan；不修改 CR。
	view, err = s.View(ctx)
	if err != nil || view.ConfVersion != 11 || handler.reads.Load() != 2 {
		t.Fatal(view, err)
	}
	if err := s.Change(ctx, "same-action", lifecycle.Add, 4, "peer:7001", view.ConfVersion); err != nil {
		t.Fatal(err)
	}
	if err := s.Transfer(ctx, 1, 2, 11); err != nil {
		t.Fatal(err)
	}
	if err := s.Transfer(ctx, 1, 2, 10); err == nil {
		t.Fatal("stale transfer accepted")
	}
}
