package discovery

import (
	"Threshold/pkg/proto/pb"
	"slices"
	"testing"
)

func TestIndependentResourceDeltas(t *testing.T) {
	h := NewHub()
	ch, stop := h.Subscribe()
	defer stop()
	a, b := Endpoint{1, "a:80"}, Endpoint{2, "b:80"}
	h.publish([]Endpoint{a})
	first := <-ch
	ep := first.EndpointDelta(nil)
	sample := &pb.GatewayLoad{Capacity: 10, SampledUnixMs: 100}
	h.update(func(s *resourceStore) bool {
		return s.replaceLoads(first.Version, map[uint64]*pb.GatewayLoad{1: sample})
	})
	second := <-ch
	load := second.LoadDelta(nil)
	load.Updated[1].Capacity = 99
	if second.loads[1].Capacity != 10 || len(second.EndpointDelta(ep.Versions).Updated) != 0 {
		t.Fatal("load update changed shared state")
	}
	h.publish([]Endpoint{a, b})
	third := <-ch
	if d := third.EndpointDelta(ep.Versions); len(d.Updated) != 1 || d.Updated[2] != b {
		t.Fatal(d)
	}
	if d := third.LoadDelta(load.Versions); len(d.Updated) != 0 || !slices.Equal(d.Removed, []uint64{1}) {
		t.Fatal(d)
	}
	// 慢订阅者错过删除和重新加入，仍需拿到同名资源的新版本及旧负载撤回。
	h.publish([]Endpoint{b})
	h.publish([]Endpoint{a})
	last := <-ch
	if d := last.EndpointDelta(third.EndpointDelta(nil).Versions); d.Updated[1] != a || !slices.Equal(d.Removed, []uint64{2}) {
		t.Fatal(d)
	}
	if d := last.LoadDelta(load.Versions); !slices.Equal(d.Removed, []uint64{1}) {
		t.Fatal(d)
	}
}
