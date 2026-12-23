package gateway

import (
	"Threshold/controlplane/discovery"
	"Threshold/pkg/proto/pb"
	"context"
	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReconnectAndWithdraw(t *testing.T) {
	t.Run("Watch", func(t *testing.T) { testReconnect(t, false) })
	t.Run("DeltaADS", func(t *testing.T) { testReconnect(t, true) })
}

func testReconnect(t *testing.T, ads bool) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := func(addr string) (*discovery.Hub, string, *grpc.Server) {
		l, e := net.Listen("tcp4", addr)
		if e != nil {
			t.Fatal(e)
		}
		h := discovery.NewHub()
		s := grpc.NewServer()
		pb.RegisterGatewayDiscoveryServer(s, &discovery.Service{Hub: h})
		xds.RegisterAggregatedDiscoveryServiceServer(s, &discovery.Service{Hub: h})
		go s.Serve(l)
		t.Cleanup(s.Stop)
		return h, l.Addr().String(), s
	}
	h, addr, s := start("127.0.0.1:0")
	conn, e := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	d := &Discovery{}
	if ads {
		go d.RunADS(ctx, conn, "client-1", nil)
	} else {
		go d.Run(ctx, pb.NewGatewayDiscoveryClient(conn), nil)
	}
	wait := func(n int, old string) *view {
		t.Helper()
		until := time.Now().Add(8 * time.Second)
		for time.Now().Before(until) {
			v := d.current.Load()
			if v != nil && len(v.addresses) == n && v.epoch != old {
				return v
			}
			time.Sleep(time.Millisecond * 10)
		}
		t.Fatal("snapshot timeout")
		return nil
	}
	a := discovery.Endpoint{ID: 1, Address: "127.0.0.1:8443"}
	b := discovery.Endpoint{ID: 2, Address: "127.0.0.1:8444"}
	if e = h.Replace([]discovery.Endpoint{a, b}); e != nil {
		t.Fatal(e)
	}
	first := wait(2, "")
	// 两种协议必须使用相同的拓扑版本与负载新鲜度语义。
	sampling, stop := context.WithCancel(ctx)
	defer stop()
	go h.Observe(sampling, func(_ context.Context, ep discovery.Endpoint) (*pb.ClusterStatusResponse, error) {
		return &pb.ClusterStatusResponse{Enabled: true, Id: ep.ID, Load: &pb.ListenerLoad{Capacity: 100, Occupied: 5, Active_10S: 2, BytesPerSecond: 300, BandwidthBytesPerSecond: 500}}, nil
	})
	for deadline := time.Now().Add(4 * time.Second); ; {
		if l, ok := d.Load(1); ok && l.Active10s == 2 && l.Occupied == 5 && l.Capacity == 100 && l.BytesPerSecond == 300 && l.BandwidthBytesPerSecond == 500 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("load not received")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if d.current.Load().version != first.version {
		t.Fatal("load changed topology version")
	}
	pick := func() (netip.AddrPort, error) { return d.Pick(ctx, netip.AddrPort{}, netip.AddrPort{}) }
	for _, want := range []string{a.Address, b.Address, a.Address} {
		if got, e := pick(); e != nil || got.String() != want {
			t.Fatal(got, e)
		}
	}
	h.Replace(nil)
	wait(0, "")
	if _, ok := d.Load(1); ok {
		t.Fatal("withdrawn member retained load")
	}
	if _, e = pick(); e != ErrUnavailable {
		t.Fatal(e)
	}
	s.Stop()
	h, _, _ = start(addr)
	h.Replace([]discovery.Endpoint{b})
	v := wait(1, first.epoch)
	if v.version != 1 {
		t.Fatal(v)
	}
	expired := *v
	expired.until = time.Now().Add(-time.Second)
	d.current.Store(&expired)
	if _, e = pick(); e != ErrUnavailable {
		t.Fatal(e)
	}
}
