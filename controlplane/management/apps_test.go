package management

import (
	"Threshold/pkg/proto/pb"
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

func TestGuardAndInlineOnly(t *testing.T) {
	p := &peer{id: 2}
	s := Apps{Peers: []grpc.ClientConnInterface{p}}
	req := &pb.UpsertAppRequest{ExpectedVersion: 7, App: &pb.AppResource{Id: "app"}}
	if _, err := s.UpsertApp(t.Context(), req); status.Code(err) != codes.FailedPrecondition {
		t.Fatal(err)
	}
	var ids []string
	s.CheckOwnership = func(_ context.Context, id string) error {
		ids = append(ids, id)
		return status.Error(codes.FailedPrecondition, "owned")
	}
	_, _ = s.UpsertApp(t.Context(), req)
	_, _ = s.DeleteApp(t.Context(), &pb.DeleteAppRequest{Id: "app", ExpectedVersion: 7})
	for _, r := range []*pb.ReloadSecurityRuntimeRequest{
		{ConfigPath: "server.yaml", ConfigYaml: []byte("x"), ExpectedVersion: 7}, {ExpectedVersion: 7}, {ConfigYaml: []byte("x")},
	} {
		if _, err := s.ReloadSecurityRuntime(t.Context(), r); status.Code(err) != codes.InvalidArgument {
			t.Fatal(err)
		}
	}
	_, _ = s.ReloadSecurityRuntime(t.Context(), &pb.ReloadSecurityRuntimeRequest{ConfigYaml: []byte("x"), ExpectedVersion: 7})
	if len(ids) != 3 || ids[0] != "app" || ids[1] != "app" || ids[2] != "" || p.writes != 0 {
		t.Fatal(ids, p.writes)
	}
}

type peer struct {
	grpc.ClientConnInterface
	id     uint64
	writes int
}

func TestMemberIdentityBeforeToken(t *testing.T) {
	p := &peer{id: 2}
	s := Apps{Peers: []grpc.ClientConnInterface{p}}
	for _, id := range []uint64{0, 8, 2} {
		s.Current = func() []Member {
			if id == 0 {
				return nil
			}
			return []Member{{ID: id, Conn: p}}
		}
		_, err := s.leader(t.Context())
		if (id == 2) != (err == nil) {
			t.Fatalf("member %d: %v", id, err)
		}
	}
}

func (p *peer) Invoke(ctx context.Context, method string, in, out any, opts ...grpc.CallOption) error {
	switch method {
	case pb.ClusterControl_GetStatus_FullMethodName:
		s := out.(*pb.ClusterStatusResponse)
		s.Enabled, s.Id, s.Leader = true, p.id, 2
		return nil
	case pb.SecurityProxy_UpsertApp_FullMethodName:
		p.writes++
		req := in.(*pb.UpsertAppRequest)
		if req.ExpectedVersion != 7 || req.Token != "test" || req.App.Id != "app" {
			return status.Error(codes.InvalidArgument, "request changed")
		}
		return status.Error(codes.Unavailable, "response lost")
	}
	return status.Error(codes.Unimplemented, "unexpected method")
}

func TestAppMutationBoundary(t *testing.T) {
	a, b := &peer{id: 1}, &peer{id: 2}
	s := Apps{Peers: []grpc.ClientConnInterface{a, b}, CheckOwnership: func(context.Context, string) error { return nil }}
	req := &pb.UpsertAppRequest{Token: "test", App: &pb.AppResource{Id: "app"}}
	if _, e := s.UpsertApp(t.Context(), req); status.Code(e) != codes.InvalidArgument {
		t.Fatal(e)
	}
	req.ExpectedVersion = 7
	if _, e := s.UpsertApp(t.Context(), req); status.Code(e) != codes.Unavailable {
		t.Fatal(e)
	}
	if a.writes != 0 || b.writes != 1 {
		t.Fatal("unexpected replay or follower write")
	}
	if _, e := s.ReloadServerConfig(t.Context(), &pb.ReloadServerConfigRequest{}); status.Code(e) != codes.Unimplemented {
		t.Fatal(e)
	}
}
