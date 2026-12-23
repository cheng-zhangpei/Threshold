package discovery

import (
	"Threshold/pkg/ads"
	"context"
	"net"
	"testing"
	"time"

	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// 真正通过标准 ADS stub 收发，断线后只上报客户端已经接受的版本。
func TestADSCoalesceNACKResume(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hub := NewHub()
	server := grpc.NewServer()
	xds.RegisterAggregatedDiscoveryServiceServer(server, &Service{Hub: hub})
	go server.Serve(l)
	defer server.Stop()
	conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := xds.NewAggregatedDiscoveryServiceClient(conn)
	var st xds.AggregatedDiscoveryService_DeltaAggregatedResourcesClient
	send := func(r *xds.DeltaDiscoveryRequest) {
		r.TypeUrl = ads.Endpoint
		if e := st.Send(r); e != nil {
			t.Fatal(e)
		}
	}
	open := func(known map[string]string) {
		st, err = client.DeltaAggregatedResources(ctx)
		if err != nil {
			t.Fatal(err)
		}
		send(&xds.DeltaDiscoveryRequest{ResourceNamesSubscribe: []string{"*"}, InitialResourceVersions: known})
	}
	recv := func() *xds.DeltaDiscoveryResponse {
		r, e := st.Recv()
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	a, b, c := Endpoint{1, "a:80"}, Endpoint{2, "b:80"}, Endpoint{3, "c:80"}
	hub.publish([]Endpoint{a})
	open(nil)
	first := recv()
	if len(first.Resources) != 1 {
		t.Fatal(first)
	}
	known := map[string]string{"gateway/1": first.Resources[0].Version}
	hub.publish([]Endpoint{a, b})
	send(&xds.DeltaDiscoveryRequest{ResponseNonce: "stale"})
	send(&xds.DeltaDiscoveryRequest{ResponseNonce: first.Nonce})
	second := recv()
	if len(second.Resources) != 1 || second.Resources[0].Name != "gateway/2" {
		t.Fatal(second)
	}
	send(&xds.DeltaDiscoveryRequest{ResponseNonce: second.Nonce, ErrorDetail: status.New(codes.InvalidArgument, "test").Proto()})
	hub.publish([]Endpoint{a, c})
	third := recv()
	if len(third.Resources) != 1 || third.Resources[0].Name != "gateway/3" || len(third.RemovedResources) != 0 {
		t.Fatal(third)
	}
	// 丢失 ACK；新流凭本地版本恢复，补发离线期间移除的节点，不重复发送 A。
	known["gateway/3"] = third.Resources[0].Version
	st.CloseSend()
	hub.publish([]Endpoint{a})
	open(known)
	resumed := recv()
	if len(resumed.Resources) != 0 || len(resumed.RemovedResources) != 1 || resumed.RemovedResources[0] != "gateway/3" {
		t.Fatal(resumed)
	}
}
