package discovery

import (
	"Threshold/pkg/ads"
	"Threshold/pkg/proto/pb"
	"maps"
	"strconv"
	"time"

	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// 仅实现当前单集群的显式 * 订阅。认证和集群范围由监听端口决定，
// 不使用客户端自报的 node.id 选择集群。每条流有独立的两个确认进度。
type progress struct {
	known, sent, rejected map[uint64]string
	nonce                 string
	since                 time.Time
	initial               bool
}

func (p *progress) request(r *xds.DeltaDiscoveryRequest) error {
	if len(r.ResourceNamesUnsubscribe) != 0 {
		return status.Error(codes.InvalidArgument, "wildcard subscription only")
	}
	if p.known == nil {
		if len(r.ResourceNamesSubscribe) != 1 || r.ResourceNamesSubscribe[0] != "*" || r.ResponseNonce != "" || r.ErrorDetail != nil || len(r.InitialResourceVersions) > ads.MaxNodes {
			return status.Error(codes.InvalidArgument, "expected initial wildcard subscription")
		}
		p.known = make(map[uint64]string)
		for name, v := range r.InitialResourceVersions {
			id, ok := ads.ID(name)
			if !ok || v == "" || len(v) > 128 {
				return status.Error(codes.InvalidArgument, "invalid initial resource version")
			}
			p.known[id] = v
		}
		p.initial = true
		return nil
	}
	if len(r.ResourceNamesSubscribe) != 0 || len(r.InitialResourceVersions) != 0 || r.ResponseNonce == "" {
		return status.Error(codes.InvalidArgument, "expected ACK or NACK")
	}
	// 迟到的确认绝不能推进另一批资源的版本。
	if r.ResponseNonce != p.nonce {
		return nil
	}
	if r.ErrorDetail == nil {
		p.known = p.sent
		p.rejected = nil
	} else {
		p.rejected = p.sent
	}
	p.nonce = ""
	p.sent = nil
	return nil
}

// 只从最后确认的基线计算差异，不能把 Send 成功当成 ACK。
// Threshold 客户端按整个响应原子接受或拒绝。同一份被拒的资源不立即重发。
func (p *progress) response(s Snapshot, kind string, heartbeat bool) (*xds.DeltaDiscoveryResponse, error) {
	if p.known == nil || p.nonce != "" || s.Version == 0 {
		return nil, nil
	}
	versions := s.endpointVersions
	if kind == ads.Load {
		versions = s.loadVersions
	}
	if p.rejected != nil && maps.Equal(versions, p.rejected) {
		return nil, nil
	}
	if !p.initial && maps.Equal(versions, p.known) && !heartbeat {
		return nil, nil
	}
	out := &xds.DeltaDiscoveryResponse{TypeUrl: kind, SystemVersionInfo: s.Epoch + ":" + strconv.FormatUint(s.Version, 10)}
	var removed []uint64
	if kind == ads.Endpoint {
		delta := s.EndpointDelta(p.known)
		removed = delta.Removed
		for id, ep := range delta.Updated {
			a, err := anypb.New(&pb.GatewayEndpoint{MemberId: id, Address: ep.Address})
			if err != nil {
				return nil, err
			}
			out.Resources = append(out.Resources, &xds.Resource{Name: ads.Name(id), Version: versions[id], Resource: a})
		}
	} else {
		delta := s.LoadDelta(p.known)
		removed = delta.Removed
		for id, l := range delta.Updated {
			a, err := anypb.New(&pb.GatewayLoadSample{EndpointVersion: s.endpointVersions[id], Load: l})
			if err != nil {
				return nil, err
			}
			out.Resources = append(out.Resources, &xds.Resource{Name: ads.Name(id), Version: versions[id], Resource: a})
		}
	}
	for _, id := range removed {
		out.RemovedResources = append(out.RemovedResources, ads.Name(id))
	}
	// 首次空响应区分“尚未同步”与“同步后没有节点”。心跳不改变资源版本。
	p.initial = false
	p.sent = versions
	return out, nil
}

func (s *Service) DeltaAggregatedResources(stream xds.AggregatedDiscoveryService_DeltaAggregatedResourcesServer) error {
	updates, stop := s.Hub.subscribe(s.MaxSubscriptions)
	if stop == nil {
		return status.Error(codes.ResourceExhausted, "discovery subscription limit reached")
	}
	defer stop()
	// 单独读流；只有主循环写流和修改进度。阻塞的客户端不持有 Hub 的锁。
	type result struct {
		r   *xds.DeltaDiscoveryRequest
		err error
	}
	input := make(chan result)
	go func() {
		for {
			r, e := stream.Recv()
			select {
			case input <- result{r, e}:
			case <-stream.Context().Done():
				return
			}
			if e != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	states := map[string]*progress{ads.Endpoint: {}, ads.Load: {}}
	var latest Snapshot
	var serial uint64
	start := time.Now()
	for {
		heartbeat := false
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case msg := <-input:
			if msg.err != nil {
				return msg.err
			}
			p := states[msg.r.TypeUrl]
			if p == nil {
				return status.Error(codes.InvalidArgument, "unsupported resource type")
			}
			if err := p.request(msg.r); err != nil {
				return err
			}
		case latest = <-updates:
		case <-tick.C:
			heartbeat = true
			if states[ads.Endpoint].known == nil && states[ads.Load].known == nil && time.Since(start) >= time.Minute {
				return status.Error(codes.DeadlineExceeded, "subscription timeout")
			}
		}
		for _, kind := range []string{ads.Endpoint, ads.Load} {
			p := states[kind]
			if p.nonce != "" && time.Since(p.since) >= time.Minute {
				return status.Error(codes.DeadlineExceeded, "ACK timeout")
			}
			out, err := p.response(latest, kind, heartbeat && kind == ads.Endpoint)
			if err != nil {
				return err
			}
			if out == nil {
				continue
			}
			serial++
			out.Nonce = strconv.FormatUint(serial, 10)
			p.nonce, p.since = out.Nonce, time.Now()
			if err = stream.Send(out); err != nil {
				return err
			}
		}
	}
}
