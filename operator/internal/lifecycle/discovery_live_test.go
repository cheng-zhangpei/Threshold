package lifecycle

import (
	"Threshold/client/gateway"
	core "Threshold/controlplane/discovery"
	watch "Threshold/operator/discovery"
	"Threshold/operator/internal/kubeaccess"
	"Threshold/pkg/proto/pb"
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// 仅对预先隔离、未被 Operator 接管的验收 CR 运行。模拟成员观察值，
// 真实写入 status，经过 LIST/WATCH 和本机 gRPC 流，绝不改动业务集群成员。
func TestDiscoveryLiveAPI(t *testing.T) {
	path := os.Getenv("THRESHOLD_LAB_KUBECONFIG")
	if path == "" {
		t.Skip("requires isolated test CR")
	}
	const ns = "threshold-discovery-lab"
	const name = "discovery-check"
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cfg, e := kubeaccess.Load(path)
	if e != nil {
		t.Fatal(e)
	}
	c, e := dynamic.NewForConfig(cfg)
	if e != nil {
		t.Fatal(e)
	}
	api := c.Resource(crResource).Namespace(ns)
	cr, e := api.Get(ctx, name, metav1.GetOptions{})
	if e != nil || cr.GetLabels()["threshold.io/discovery-test"] != "true" {
		t.Fatal("missing isolated CR", e)
	}
	hub := core.NewHub()
	go watch.Run(ctx, c, ns, name, hub, func(err error) { t.Error(err) })
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server := grpc.NewServer()
	defer server.Stop()
	pb.RegisterGatewayDiscoveryServer(server, &core.Service{Hub: hub})
	go server.Serve(l)
	conn, e := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	sub, e := pb.NewGatewayDiscoveryClient(conn).Watch(ctx, &pb.WatchGatewaysRequest{})
	if e != nil {
		t.Fatal(e)
	}
	r := Reconciler{Client: c}
	ids := []uint64{1, 2, 3, 4, 5}
	view := voters(ids...)
	view.Leader = 1
	ready := map[int]bool{}
	for i, n := range []int{3, 4, 5, 4, 3, 0} {
		for j := range ids {
			ready[j] = j < n
		}
		if e = r.publishEndpoints(ctx, cr, ids, len(ids), ready, view, ""); e != nil {
			t.Fatal(e)
		}
		snap, e := sub.Recv()
		if e != nil || len(snap.Endpoints) != n || snap.Version != uint64(i+1) {
			t.Fatalf("snapshot %v %v", snap, e)
		}
		for j, node := range snap.Endpoints {
			if node.MemberId != ids[j] {
				t.Fatal("unexpected member")
			}
		}
		t.Logf("snapshot v%d: %d eligible endpoints", snap.Version, n)
		cr, e = api.Get(ctx, name, metav1.GetOptions{})
		if e != nil {
			t.Fatal(e)
		}
	}
	// 再验证 Client 实际换址。使用本机测试端口，不把内部 DNS 伪装成外部可达。
	d := &gateway.Discovery{}
	go d.Run(ctx, pb.NewGatewayDiscoveryClient(conn), nil)
	for _, addr := range []string{"127.0.0.1:18441", "127.0.0.1:18442"} {
		if e = unstructured.SetNestedSlice(cr.Object, []any{map[string]any{"memberID": "1", "address": addr}}, "status", "membership", "endpoints"); e != nil {
			t.Fatal(e)
		}
		cr, e = api.UpdateStatus(ctx, cr, metav1.UpdateOptions{})
		if e != nil {
			t.Fatal(e)
		}
		for {
			a, err := d.Pick(ctx, netip.AddrPort{}, netip.AddrPort{})
			if err == nil && a.String() == addr {
				t.Log("client selected", a)
				break
			}
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}
