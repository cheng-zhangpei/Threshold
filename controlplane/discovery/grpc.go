package discovery

import (
	"Threshold/pkg/proto/pb"
	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"time"
)

// Service 只暴露单集群拓扑，不能借此连接写配置。每条流自己发送，
// 即使 Send 被慢客户端阻塞，Hub 仍可为其他订阅者更新快照。
type Service struct {
	pb.UnimplementedGatewayDiscoveryServer
	xds.UnimplementedAggregatedDiscoveryServiceServer
	Hub              *Hub
	MaxSubscriptions int
}

func (s *Service) Watch(_ *pb.WatchGatewaysRequest, stream grpc.ServerStreamingServer[pb.GatewaySnapshot]) error {
	updates, stop := s.Hub.subscribe(s.MaxSubscriptions)
	if stop == nil {
		return status.Error(codes.ResourceExhausted, "discovery subscription limit reached")
	}
	defer stop()
	// 心跳只证明订阅通道存活，不表示 Kubernetes 或 Raft 达到了某个进度。
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	var last *pb.GatewaySnapshot
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case snap := <-updates:
			last = &pb.GatewaySnapshot{Epoch: snap.Epoch, Version: snap.Version}
			for _, n := range snap.nodes {
				last.Endpoints = append(last.Endpoints, &pb.GatewayEndpoint{MemberId: n.ID, Address: n.Address, Load: snap.loads[n.ID]})
			}
		case <-tick.C:
			if last == nil {
				continue
			}
		}
		if err := stream.Send(last); err != nil {
			return err
		}
	}
}
