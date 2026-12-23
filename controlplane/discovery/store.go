package discovery

import (
	"Threshold/pkg/proto/pb"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
)

// resourceStore 只保存当前资源，不保存事件历史或客户端的 ACK。由 Hub.mu 保护。
// 发布后的切片和 map 不再修改，旧 Watch 和增量订阅可以共享同一份快照。
type resourceStore struct {
	current Snapshot
	serial  uint64
}

// 资源版本仅做相等判断。进程重启后 Epoch 改变，旧版本不会误命中新资源。
func (s *resourceStore) nextVersion() string {
	s.serial++
	return s.current.Epoch + ":" + strconv.FormatUint(s.serial, 10)
}

// 拓扑先发布，不等待采样。地址没变可复用资源版本，但不继承上一拓扑的负载。
func (s *resourceStore) replaceEndpoints(nodes []Endpoint) bool {
	return s.replaceTopology(nodes, 0)
}

func (s *resourceStore) replaceTopology(nodes []Endpoint, source uint64) bool {
	slices.SortFunc(nodes, func(a, b Endpoint) int { return strings.Compare(a.Address, b.Address) })
	old := s.current
	if old.Version != 0 && old.SourceVersion == source && slices.Equal(old.nodes, nodes) {
		return false
	}
	next := Snapshot{
		Epoch: old.Epoch, Version: old.Version + 1, nodes: nodes,
		SourceVersion: source, Revision: old.Revision,
		endpointVersions: make(map[uint64]string),
		loadVersions:     make(map[uint64]string), loads: make(map[uint64]*pb.GatewayLoad),
	}
	for _, ep := range nodes {
		id := ep.ID
		if !slices.Contains(old.nodes, ep) || source > old.SourceVersion+1 {
			next.endpointVersions[id] = s.nextVersion()
			continue
		}
		next.endpointVersions[id] = old.endpointVersions[id]
	}
	s.current = next
	return true
}

// Observer 串行交付整轮结果。采样期间拓扑发生过变化就丢弃本轮；
// 失败的节点撤回负载而非撤回地址。采样时间也是内容，不能用旧时间冒充新采样。
func (s *resourceStore) replaceLoads(topology uint64, samples map[uint64]*pb.GatewayLoad) bool {
	old := s.current
	if topology == 0 || topology != old.Version {
		return false
	}
	loads := make(map[uint64]*pb.GatewayLoad)
	versions := make(map[uint64]string)
	changed := false
	for _, ep := range old.nodes {
		id := ep.ID
		v := samples[id]
		if v == nil {
			continue
		}
		if proto.Equal(old.loads[id], v) {
			loads[id], versions[id] = old.loads[id], old.loadVersions[id]
		} else {
			loads[id], versions[id] = v, s.nextVersion()
			changed = true
		}
	}
	if !changed && len(loads) == len(old.loads) {
		return false
	}
	s.current.loads, s.current.loadVersions = loads, versions
	return true
}

// ResourceDelta 按成员 ID 标识资源。端点与负载使用各自的已确认版本表。
// 返回值不引用内部 map；计算差异不意味着客户端已经确认。
type ResourceDelta[T any] struct {
	Updated  map[uint64]T
	Versions map[uint64]string
	Removed  []uint64
}

func diff[T any](current, known map[uint64]string, value func(uint64) T) ResourceDelta[T] {
	d := ResourceDelta[T]{Updated: make(map[uint64]T), Versions: make(map[uint64]string)}
	for id, version := range current {
		if known[id] != version {
			d.Updated[id], d.Versions[id] = value(id), version
		}
	}
	for id := range known {
		if _, ok := current[id]; !ok {
			d.Removed = append(d.Removed, id)
		}
	}
	slices.Sort(d.Removed)
	return d
}

func (s Snapshot) EndpointDelta(known map[uint64]string) ResourceDelta[Endpoint] {
	nodes := make(map[uint64]Endpoint, len(s.nodes))
	for _, ep := range s.nodes {
		nodes[ep.ID] = ep
	}
	return diff(s.endpointVersions, known, func(id uint64) Endpoint { return nodes[id] })
}

func (s Snapshot) LoadDelta(known map[uint64]string) ResourceDelta[*pb.GatewayLoad] {
	return diff(s.loadVersions, known, func(id uint64) *pb.GatewayLoad {
		return proto.CloneOf(s.loads[id])
	})
}
