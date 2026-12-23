package gateway

import (
	"Threshold/pkg/ads"
	"Threshold/pkg/proto/pb"
	"testing"
	"time"

	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestADSOutOfOrderAndInvalidBatch(t *testing.T) {
	c := adsCache{endpoints: map[uint64]*xds.Resource{}, loads: map[uint64]*xds.Resource{}}
	load, _ := anypb.New(&pb.GatewayLoadSample{EndpointVersion: "one", Load: &pb.GatewayLoad{Capacity: 10, SampledUnixMs: time.Now().UnixMilli()}})
	batch := &xds.DeltaDiscoveryResponse{TypeUrl: ads.Load, SystemVersionInfo: "e:1", Resources: []*xds.Resource{{Name: "gateway/1", Version: "sample", Resource: load}}}
	v, err := c.apply(batch)
	if err != nil || v != nil {
		t.Fatal("load created topology", err)
	}
	address := func(version, addr string) *xds.Resource {
		a, _ := anypb.New(&pb.GatewayEndpoint{MemberId: 1, Address: addr})
		return &xds.Resource{Name: "gateway/1", Version: version, Resource: a}
	}
	v, err = c.apply(&xds.DeltaDiscoveryResponse{TypeUrl: ads.Endpoint, SystemVersionInfo: "e:1", Resources: []*xds.Resource{address("one", "a:80")}})
	if err != nil || len(v.loads) != 1 {
		t.Fatal(err)
	}
	v, err = c.apply(&xds.DeltaDiscoveryResponse{TypeUrl: ads.Endpoint, SystemVersionInfo: "e:2"})
	if err != nil || len(v.loads) != 0 {
		t.Fatal("old sample survived a topology change with unchanged endpoint", err)
	}
	v, err = c.apply(batch)
	if err != nil || v != nil {
		t.Fatal("late sample leaked into a new topology", err)
	}
	batch.SystemVersionInfo = "e:2"
	v, err = c.apply(batch)
	if err != nil || len(v.loads) != 1 {
		t.Fatal("matching sample missing", err)
	}
	next := c
	_, err = next.apply(&xds.DeltaDiscoveryResponse{TypeUrl: ads.Endpoint, SystemVersionInfo: "e:2", Resources: []*xds.Resource{address("two", "invalid")}})
	if err == nil || c.endpoints[1].Version != "one" {
		t.Fatal("invalid update affected previous snapshot")
	}
	v, err = c.apply(&xds.DeltaDiscoveryResponse{TypeUrl: ads.Endpoint, SystemVersionInfo: "e:3", Resources: []*xds.Resource{address("three", "b:80")}})
	if err != nil || len(v.loads) != 0 {
		t.Fatal("stale load survived address change", err)
	}
}

func TestADSStageLoadsUntilTopologySwitch(t *testing.T) {
	c := adsCache{endpoints: map[uint64]*xds.Resource{}, loads: map[uint64]*xds.Resource{}}
	ep, _ := anypb.New(&pb.GatewayEndpoint{MemberId: 1, Address: "a:8443"})
	top := func(ver string) *xds.DeltaDiscoveryResponse {
		return &xds.DeltaDiscoveryResponse{TypeUrl: ads.Endpoint, SystemVersionInfo: ver}
	}
	load := func(ver string, occupied uint64) *xds.DeltaDiscoveryResponse {
		body, _ := anypb.New(&pb.GatewayLoadSample{EndpointVersion: "addr", Load: &pb.GatewayLoad{Capacity: 10, Occupied: occupied, SampledUnixMs: time.Now().UnixMilli()}})
		return &xds.DeltaDiscoveryResponse{TypeUrl: ads.Load, SystemVersionInfo: ver, Resources: []*xds.Resource{{Name: "gateway/1", Version: "sample-" + ver, Resource: body}}}
	}
	accept := func(msg *xds.DeltaDiscoveryResponse) *view {
		t.Helper()
		v, err := c.apply(msg)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := top("e:10")
	first.Resources = []*xds.Resource{{Name: "gateway/1", Version: "addr", Resource: ep}}
	accept(first)
	old := accept(load("e:10", 3))
	if accept(load("e:11", 8)) != nil || c.until != old.until || c.loads[1].Version != "sample-e:11" {
		t.Fatal("early load published or not staged")
	}
	if _, err := c.apply(load("e:11", 11)); err == nil {
		t.Fatal("invalid staged load accepted")
	}
	if v := accept(top("e:10")); v.loads[1].Occupied != 3 {
		t.Fatal("heartbeat replaced current sample")
	}
	if v := accept(top("e:11")); v.loads[1].Occupied != 8 || old.loads[1].Occupied != 3 {
		t.Fatal("incorrect cutover")
	}
	withdraw := &xds.DeltaDiscoveryResponse{TypeUrl: ads.Load, SystemVersionInfo: "e:12", RemovedResources: []string{"gateway/1"}}
	if accept(withdraw) != nil || accept(top("e:11")).loads[1].Occupied != 8 {
		t.Fatal("early removal affected active view")
	}
	shrink := top("e:12")
	shrink.RemovedResources = []string{"gateway/1"}
	if v := accept(shrink); len(v.ids) != 0 || len(v.loads) != 0 {
		t.Fatal("removed endpoint retained")
	}
	if accept(load("e:11", 3)) != nil || len(accept(load("e:12", 4)).ids) != 0 {
		t.Fatal("load resurrected endpoint")
	}
}
