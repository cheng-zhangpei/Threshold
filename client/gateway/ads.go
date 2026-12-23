package gateway

import (
	"Threshold/pkg/ads"
	"Threshold/pkg/proto/pb"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// 只保留已经校验通过的资源。重连时上报它们的版本，不复用旧流的 nonce。
type adsCache struct {
	endpoints, loads map[uint64]*xds.Resource
	// loads 是 ADS 已接收的资源（含提前到达的样本），用于重连报版本。
	// active 只保留当前拓扑的负载。两张表共享不可变资源，不保存历史队列。
	active map[uint64]*xds.Resource
	// 增量响应只修改部分资源，未更新的样本不能借用新响应的拓扑版本。
	loadTopology map[uint64]string
	epoch        string
	version      uint64
	until        time.Time
}

func (d *Discovery) RunADS(ctx context.Context, conn grpc.ClientConnInterface, id string, report func(error)) {
	c := adsCache{endpoints: make(map[uint64]*xds.Resource), loads: make(map[uint64]*xds.Resource)}
	client := xds.NewAggregatedDiscoveryServiceClient(conn)
	d.run(ctx, func(parent context.Context) (bool, error) {
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		timer := time.AfterFunc(time.Minute, cancel)
		defer timer.Stop()
		stream, err := client.DeltaAggregatedResources(ctx)
		if err != nil {
			return false, err
		}
		for _, kind := range []string{ads.Endpoint, ads.Load} {
			known := c.endpoints
			if kind == ads.Load {
				known = c.loads
			}
			req := &xds.DeltaDiscoveryRequest{TypeUrl: kind, ResourceNamesSubscribe: []string{"*"}, InitialResourceVersions: map[string]string{}}
			if kind == ads.Endpoint {
				req.Node = &core.Node{Id: id}
			}
			for _, r := range known {
				req.InitialResourceVersions[r.Name] = r.Version
			}
			if err := stream.Send(req); err != nil {
				return false, err
			}
		}
		synced := false
		for {
			msg, err := stream.Recv()
			if err != nil {
				return synced, err
			}
			if msg.Nonce == "" || (msg.TypeUrl != ads.Endpoint && msg.TypeUrl != ads.Load) {
				return synced, fmt.Errorf("invalid ADS envelope")
			}
			reply := &xds.DeltaDiscoveryRequest{TypeUrl: msg.TypeUrl, ResponseNonce: msg.Nonce}
			next := c
			v, err := next.apply(msg)
			if err != nil {
				reply.ErrorDetail = status.New(codes.InvalidArgument, err.Error()).Proto()
				if report != nil {
					report(err)
				}
			} else {
				// 只有拓扑确认可以续租。即便负载流一直有数据，失联的拓扑也必须过期。
				if msg.TypeUrl == ads.Endpoint {
					if !timer.Reset(time.Minute) || ctx.Err() != nil {
						return synced, context.DeadlineExceeded
					}
					synced = true
				}
				c = next
				if synced && v != nil {
					d.publish(v)
				}
			}
			if err := stream.Send(reply); err != nil {
				return synced, err
			}
		}
	}, report)
}

// 先在副本上校验整批，再由调用者一次发布，不让半批错误配置影响业务。
func (c *adsCache) apply(msg *xds.DeltaDiscoveryResponse) (*view, error) {
	endpoint := msg.TypeUrl == ads.Endpoint
	resources := maps.Clone(c.loads)
	if endpoint {
		resources = maps.Clone(c.endpoints)
	}
	seen := map[uint64]bool{}
	for _, name := range msg.RemovedResources {
		id, ok := ads.ID(name)
		if !ok || seen[id] {
			return nil, fmt.Errorf("invalid ADS removal")
		}
		seen[id] = true
		delete(resources, id)
	}
	for _, r := range msg.Resources {
		id, ok := ads.ID(r.GetName())
		if !ok || seen[id] || r.Version == "" || len(r.Version) > 128 || r.Resource.GetTypeUrl() != msg.TypeUrl {
			return nil, fmt.Errorf("invalid ADS resource")
		}
		seen[id] = true
		resources[id] = r
	}
	if len(resources) > ads.MaxNodes {
		return nil, fmt.Errorf("too many ADS resources")
	}
	if endpoint {
		// Threshold 在不透明的系统版本里携带旧 Watch 的拓扑标识，资源差异仍按单项版本计算。
		epoch, raw, _ := strings.Cut(msg.SystemVersionInfo, ":")
		rev, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || rev == 0 || epoch == "" || epoch == c.epoch && rev < c.version {
			return nil, fmt.Errorf("invalid ADS topology revision")
		}
		if c.epoch != epoch || c.version != rev {
			// 换代时从空表开始，绝不对新旧名单做并集。只取本代已到的负载；
			// 同代心跳不能用暂存的未来样本替换现有样本。
			c.active = make(map[uint64]*xds.Resource)
			for id := range resources {
				if c.loadTopology[id] == msg.SystemVersionInfo {
					c.active[id] = c.loads[id]
				}
			}
		}
		c.epoch, c.version, c.endpoints, c.until = epoch, rev, resources, time.Now().Add(time.Minute)
	} else {
		epoch, raw, _ := strings.Cut(msg.SystemVersionInfo, ":")
		rev, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || epoch == "" || rev == 0 {
			return nil, fmt.Errorf("invalid ADS load topology")
		}
		// 暂存也必须先校验，否则坏样本会被 ACK，直到拓扑切换才暴露。
		for _, r := range msg.Resources {
			if _, err := decodeSample(r); err != nil {
				return nil, err
			}
		}
		if epoch == c.epoch && rev < c.version {
			return nil, nil
		}
		versions := make(map[uint64]string, len(resources))
		for id := range resources {
			versions[id] = c.loadTopology[id]
			if seen[id] {
				versions[id] = msg.SystemVersionInfo
			}
		}
		c.loadTopology = versions
		c.loads = resources
		if epoch != c.epoch || rev != c.version {
			// 仅更新订阅基线，不触碰已发布视图、拓扑租期或本地连接基线。
			return nil, nil
		}
		c.active = maps.Clone(c.active)
		for id := range seen {
			if r := resources[id]; r != nil && c.endpoints[id] != nil {
				c.active[id] = r
			} else {
				delete(c.active, id)
			}
		}
	}
	snap := &pb.GatewaySnapshot{Epoch: c.epoch, Version: c.version}
	addresses := map[string]bool{}
	nodes := map[uint64]*pb.GatewayEndpoint{}
	for id, r := range c.endpoints {
		n := new(pb.GatewayEndpoint)
		if r.Resource.UnmarshalTo(n) != nil || n.MemberId != id || n.Load != nil || addresses[n.Address] {
			return nil, fmt.Errorf("invalid ADS endpoint")
		}
		nodes[id] = n
		addresses[n.Address] = true
		snap.Endpoints = append(snap.Endpoints, n)
	}
	for id, r := range c.active {
		sample, err := decodeSample(r)
		if err != nil {
			return nil, err
		}
		// 负载可以先到、晚到或缺失，但永远不能单独创建可拨号地址。
		if n := nodes[id]; n != nil && c.endpoints[id].Version == sample.EndpointVersion {
			n.Load = sample.Load
		}
	}
	if c.epoch == "" {
		return nil, nil
	}
	slices.SortFunc(snap.Endpoints, func(a, b *pb.GatewayEndpoint) int { return strings.Compare(a.Address, b.Address) })
	v, err := decode(snap, nil)
	if err != nil {
		return nil, err
	}
	v.until = c.until
	return v, nil
}

func decodeSample(r *xds.Resource) (*pb.GatewayLoadSample, error) {
	sample := new(pb.GatewayLoadSample)
	if r.Resource.UnmarshalTo(sample) != nil || sample.EndpointVersion == "" {
		return nil, fmt.Errorf("invalid ADS sample")
	}
	l := sample.Load
	if l == nil || l.Capacity == 0 || l.Occupied > l.Capacity || l.Active_10S > l.Occupied || l.SampledUnixMs <= 0 {
		return nil, fmt.Errorf("invalid ADS load")
	}
	return sample, nil
}
