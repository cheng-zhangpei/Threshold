// Package discovery 为单个 Threshold 集群生成业务入口快照。重启后重新接收映射，
// 不持久化成员信息，也不参与 Raft 投票。
package discovery

import (
	"Threshold/pkg/proto/pb"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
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
	nodes   []Endpoint
	loads   map[uint64]*pb.GatewayLoad
}

// 订阅者共享只读快照，不能修改其他客户端尚未发送的内容。
func (s Snapshot) Nodes() []Endpoint { return slices.Clone(s.nodes) }

type Hub struct {
	mu      sync.Mutex
	current Snapshot
	subs    map[chan Snapshot]struct{}
}

func NewHub() *Hub {
	var id [16]byte
	rand.Read(id[:])
	return &Hub{current: Snapshot{Epoch: fmt.Sprintf("%x", id)}, subs: make(map[chan Snapshot]struct{})}
}

// 管理面只读本轮已发布成员，不注册额外的长连接订阅，也不持锁执行 RPC。
func (h *Hub) Endpoints() []Endpoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.current.Nodes()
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
	if h.current.Version != 0 {
		ch <- h.current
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
	slices.SortFunc(nodes, func(a, b Endpoint) int {
		return strings.Compare(a.Address, b.Address)
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.current.Version != 0 && slices.Equal(h.current.nodes, nodes) {
		return
	}
	h.current.Version++
	h.current.nodes = nodes
	h.current.loads = nil
	h.notifyLocked()
}

func (h *Hub) notifyLocked() {
	for ch := range h.subs {
		// 所有写者持同一把锁。慢消费者最多积压一份完整快照，不阻塞其他订阅。
		select {
		case <-ch:
		default:
		}
		ch <- h.current
	}
}
