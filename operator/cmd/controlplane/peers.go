package main

import (
	"Threshold/controlplane/discovery"
	"Threshold/controlplane/management"
	"fmt"
	"google.golang.org/grpc"
	"net"
)

// 只为 CRD 支持的九个位置构造惰性 gRPC ClientConn，不主动拨号。
// DNS 来自部署身份，不采信 status 中任意主机或端口。成员变更不用重启控制面。
func trustedAddresses(name, ns string) []string {
	var result []string
	for i := 0; i < 9; i++ {
		result = append(result, fmt.Sprintf("%s-%d.%s-peer.%s.svc:50051", name, i, name, ns))
	}
	return result
}
func eligible(nodes []discovery.Endpoint, byHost map[string]grpc.ClientConnInterface) []management.Member {
	var result []management.Member
	for _, n := range nodes {
		host, port, err := net.SplitHostPort(n.Address)
		if err == nil && port == "8443" && n.ID != 0 && byHost[host] != nil {
			result = append(result, management.Member{ID: n.ID, Conn: byHost[host]})
		}
	}
	return result
}
