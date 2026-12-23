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
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-h.probe:
		case <-tick.C:
		}
		h.sample(ctx, read)
	}
}

func (h *Hub) sample(parent context.Context, read ReadStatus) {
	h.mu.Lock()
	// 取快照和消费唤醒信号必须在同一临界区，防止误吞下一版拓扑的通知。
	select {
	case <-h.probe:
	default:
	}
	base := h.store.current
	if len(base.nodes) == 0 || parent.Err() != nil {
		h.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	h.cancelProbe = cancel
	h.round++
	round := h.round
	h.mu.Unlock()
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
	h.update(func(s *resourceStore) bool {
		// 取消只能尽快中断 RPC；真正的合并条件是拓扑未变且没有更新的轮次。
		if round != h.round {
			return false
		}
		h.cancelProbe = nil
		if parent.Err() != nil || !s.replaceLoads(base.Version, loads) {
			return false
		}
		s.current.LoadRound = round
		return true
	})
}
