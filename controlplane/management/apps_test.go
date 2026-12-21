package management

import (
	"Threshold/pkg/proto/pb"
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

type peer struct {
	grpc.ClientConnInterface
	id     uint64
	writes int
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
	s := Apps{Peers: []grpc.ClientConnInterface{a, b}}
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
	if _, e := s.IssueCrossAppToken(t.Context(), &pb.IssueCrossAppTokenRequest{}); status.Code(e) != codes.Unimplemented {
		t.Fatal(e)
	}
}
