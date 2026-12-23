// Package discovery 为单个 Threshold 集群生成业务入口快照。重启后重新接收映射，
// 不持久化成员信息，也不参与 Raft 投票。
package discovery

import (
	"Threshold/pkg/proto/pb"
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
)

type Endpoint struct {
	ID      uint64
	Address string // 客户端可达的 DNS 名或 IPv4 加端口，不是 Raft peer 地址
}

// Version 只在同一个 Epoch 内递增。重连时以新订阅的首份完整快照为准。
type Snapshot struct {
	Epoch   string
	Version uint64
	// Version 是本进程的拓扑代次；SourceVersion 来自 CR（旧 CR 为零）。
	// Revision 覆盖两类发布，LoadRound 标识采样开始顺序。
	SourceVersion, Revision, LoadRound uint64
	nodes                              []Endpoint
	loads                              map[uint64]*pb.GatewayLoad
	endpointVersions                   map[uint64]string
	loadVersions                       map[uint64]string
}

// 订阅者共享只读快照，不能修改其他客户端尚未发送的内容。
func (s Snapshot) Nodes() []Endpoint { return slices.Clone(s.nodes) }

type Hub struct {
	mu          sync.Mutex
	store       resourceStore
	subs        map[chan Snapshot]struct{}
	probe       chan struct{}
	cancelProbe context.CancelFunc
	round       uint64
}

func NewHub() *Hub {
	var id [16]byte
	rand.Read(id[:])
	return &Hub{store: resourceStore{current: Snapshot{Epoch: fmt.Sprintf("%x", id)}}, subs: make(map[chan Snapshot]struct{}), probe: make(chan struct{}, 1)}
}

// 管理面只读本轮已发布成员，不注册额外的长连接订阅，也不持锁执行 RPC。
func (h *Hub) Endpoints() []Endpoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.store.current.Nodes()
}

// Subscribe 对应一条订阅流。注册和读取首份快照在同一个锁内，避免漏掉更新。
// 收到首份映射前不发送空列表；将来 gRPC handler 退出时 defer cancel()。
func (h *Hub) Subscribe() (updates <-chan Snapshot, cancel func()) {
	return h.subscribe(0)
}

// 检查和登记必须在同一把锁内。以订阅表本身计数，退出时原有的 cancel
// 同时释放订阅和名额，不需要另一份可能与表不一致的计数器。
func (h *Hub) subscribe(limit int) (updates <-chan Snapshot, cancel func()) {
	h.mu.Lock()
	if limit > 0 && len(h.subs) >= limit {
		h.mu.Unlock()
		return nil, nil
	}
	ch := make(chan Snapshot, 1)
	h.subs[ch] = struct{}{}
	if h.store.current.Version != 0 {
		ch <- h.store.current
	}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// 采集顺序变化不是拓扑变化。只有成员身份、业务地址或可用集合变化才推送。
func (h *Hub) publish(nodes []Endpoint) {
	h.update(func(s *resourceStore) bool { return s.replaceEndpoints(nodes) })
}

// 两个生产者只提交已收集的数据。更新资源与通知订阅者在同一临界区，
// 不在锁内执行网络请求。订阅者拿到完整视图，跳过中间通知也能重新计算差异。
func (h *Hub) update(change func(*resourceStore) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	before := h.store.current.Version
	if !change(&h.store) {
		return
	}
	h.store.current.Revision++
	if h.store.current.Version != before {
		// 不等网络。连续变更只留一个唤醒信号，采集器醒来后读取最新拓扑。
		if h.cancelProbe != nil {
			h.cancelProbe()
		}
		select {
		case h.probe <- struct{}{}:
		default:
		}
	}
	for ch := range h.subs {
		// 所有写者持同一把锁。慢消费者最多积压一份完整快照，不阻塞其他订阅。
		select {
		case <-ch:
		default:
		}
		ch <- h.store.current
	}
}
