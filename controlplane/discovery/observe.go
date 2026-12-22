package discovery

import (
	"Threshold/pkg/proto/pb"
	"context"
	"sync"
	"time"
)

type ReadStatus func(context.Context, Endpoint) (*pb.ClusterStatusResponse, error)

// 每轮并行查询当前已发布成员。RPC 在锁外完成，不因某一节点超时阻塞拓扑推送。
// 负载是短期观测，不写入 Raft 或 CR，也不递增拓扑版本。
func (h *Hub) Observe(ctx context.Context, read ReadStatus) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		h.sample(ctx, read)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (h *Hub) sample(parent context.Context, read ReadStatus) {
	h.mu.Lock()
	base := h.current
	h.mu.Unlock()
	if len(base.nodes) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	rows := make([]*pb.GatewayLoad, len(base.nodes))
	for i, n := range base.nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, err := read(ctx, n)
			if err != nil || !status.GetEnabled() || status.GetId() != n.ID {
				return
			}
			v := status.GetLoad()
			if v == nil || v.Capacity == 0 || v.Occupied > v.Capacity || v.Active_10S > v.Occupied {
				return
			}
			rows[i] = &pb.GatewayLoad{SampledUnixMs: time.Now().UnixMilli(), Capacity: v.Capacity, Occupied: v.Occupied, Active_10S: v.Active_10S,
				BytesPerSecond: v.BytesPerSecond, BandwidthBytesPerSecond: v.BandwidthBytesPerSecond}
		}()
	}
	wg.Wait()
	loads := make(map[uint64]*pb.GatewayLoad)
	for i, v := range rows {
		if v != nil {
			loads[base.nodes[i].ID] = v
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// 缩容、换 ID 或换地址期间返回的旧批次整批丢弃。失败的成员不继承旧值。
	if parent.Err() != nil || base.Version != h.current.Version {
		return
	}
	if len(loads) == 0 && len(h.current.loads) == 0 {
		return
	}
	h.current.loads = loads
	h.notifyLocked()
}
