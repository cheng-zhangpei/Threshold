package main

import (
	"Threshold/controlplane/discovery"
	"google.golang.org/grpc"
	"testing"
)

func TestMembersFollowPublishedOrdinals(t *testing.T) {
	hosts := map[string]grpc.ClientConnInterface{}
	for _, addr := range trustedAddresses("demo", "ns") {
		hosts[addr[:len(addr)-6]] = &grpc.ClientConn{}
	}
	var nodes []discovery.Endpoint
	for i := 0; i < 5; i++ {
		nodes = append(nodes, discovery.Endpoint{ID: uint64(i + 1), Address: trustedAddresses("demo", "ns")[i][:len("demo-0.demo-peer.ns.svc")] + ":8443"})
	}
	if len(eligible(nodes[:3], hosts)) != 3 || len(eligible(nodes, hosts)) != 5 || len(eligible(nil, hosts)) != 0 {
		t.Fatal("membership mismatch")
	}
	nodes[4].ID = 12
	nodes[3].Address = "external.example:8443"
	nodes[2].Address = "demo-2.demo-peer.ns.svc:7001"
	got := eligible(nodes, hosts)
	if len(got) != 3 || got[2].ID != 12 {
		t.Fatal(got)
	}
}
