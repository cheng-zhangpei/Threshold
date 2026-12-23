package discovery

import (
	"Threshold/pkg/proto/pb"
	"context"
	"errors"
	"testing"
	"time"
)

func TestTopologyInterruptsProbeAndCoalesces(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	h := NewHub()
	ch, cancel := h.Subscribe()
	defer cancel()
	put := func(id, version uint64) {
		t.Helper()
		if err := h.ReplaceTopology([]Endpoint{{id, "a:8443"}}, version); err != nil {
			t.Fatal(err)
		}
	}
	put(1, 10)
	started, release := make(chan struct{}), make(chan struct{})
	go h.Observe(ctx, func(probe context.Context, ep Endpoint) (*pb.ClusterStatusResponse, error) {
		if ep.ID == 1 {
			close(started)
			<-probe.Done()
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return &pb.ClusterStatusResponse{Enabled: true, Id: ep.ID, Load: &pb.ListenerLoad{Capacity: 10}}, nil
	})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("initial probe missing")
	}
	put(2, 11)
	put(3, 12)
	put(3, 12)
	for _, rev := range []uint64{11, 12} {
		if h.ReplaceTopology([]Endpoint{{2, "a:8443"}}, rev) == nil {
			t.Fatal("accepted stale or conflicting topology")
		}
	}
	first := <-ch
	if first.SourceVersion != 12 || first.Revision != 3 || len(first.loads) != 0 {
		t.Fatal("latest topology did not bypass blocked sample", first)
	}
	close(release)
	select {
	case s := <-ch:
		if s.SourceVersion != 12 || s.LoadRound != 2 || s.Revision != 4 || s.loads[3] == nil || len(s.loads) != 1 {
			t.Fatal("wrong probe result", s)
		}
	case <-ctx.Done():
		t.Fatal("waiting for periodic timer instead of topology wakeup")
	}
}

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
