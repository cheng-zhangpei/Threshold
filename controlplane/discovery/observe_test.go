package discovery

import (
	"Threshold/pkg/proto/pb"
	"context"
	"errors"
	"testing"
)

func TestSamplesFollowMemberIdentity(t *testing.T) {
	h := NewHub()
	ep := Endpoint{1, "gw:8443"}
	if e := h.Replace([]Endpoint{ep}); e != nil {
		t.Fatal(e)
	}
	ch, cancel := h.Subscribe()
	defer cancel()
	first := <-ch
	read := func(context.Context, Endpoint) (*pb.ClusterStatusResponse, error) {
		return &pb.ClusterStatusResponse{Enabled: true, Id: 1, Load: &pb.ListenerLoad{Capacity: 5, Occupied: 2, Active_10S: 1}}, nil
	}
	h.sample(t.Context(), read)
	got := <-ch
	if got.Version != first.Version || got.loads[1].GetActive_10S() != 1 {
		t.Fatal(got)
	}
	h.sample(t.Context(), func(context.Context, Endpoint) (*pb.ClusterStatusResponse, error) { return nil, errors.New("offline") })
	if v := <-ch; len(v.loads) != 0 || len(v.nodes) != 1 {
		t.Fatal(v)
	}
	h.sample(t.Context(), func(ctx context.Context, n Endpoint) (*pb.ClusterStatusResponse, error) {
		_ = h.Replace([]Endpoint{{2, n.Address}})
		return read(ctx, n)
	})
	if v := <-ch; v.Version == first.Version || len(v.loads) != 0 || v.nodes[0].ID != 2 {
		t.Fatal(v)
	}
	h.sample(t.Context(), read)
	if len(ch) > 0 {
		t.Fatal("old member accepted")
	}
}
