package gateway

import (
	"Threshold/pkg/proto/pb"
	"testing"
	"time"
)

func TestLoadLifetimeIndependentOfTopology(t *testing.T) {
	d := new(Discovery)
	e := &pb.GatewayEndpoint{MemberId: 1, Address: "gw:8443"}
	msg := &pb.GatewaySnapshot{Epoch: "a", Version: 1, Endpoints: []*pb.GatewayEndpoint{e}}
	check := func(want bool) {
		t.Helper()
		v, err := decode(msg, d.current.Load())
		if err != nil {
			t.Fatal(err)
		}
		d.current.Store(v)
		if _, ok := d.Load(1); ok != want {
			t.Fatalf("available=%v", ok)
		}
	}
	check(false)
	e.Load = &pb.GatewayLoad{Capacity: 5, SampledUnixMs: time.Now().UnixMilli()}
	check(true)
	e.Load.SampledUnixMs = time.Now().Add(-16 * time.Second).UnixMilli()
	check(false)
	e.MemberId = 2
	if _, err := decode(msg, d.current.Load()); err == nil {
		t.Fatal("same version changed ID")
	}
}
