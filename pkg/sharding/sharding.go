package sharding

import "fmt"

const (
	// DefaultSlotCount 是分片协议固定的逻辑槽位数。它一旦进入持久化
	// 路由元数据就不能随意修改，否则同一 UUID 会被映射到不同 Region。
	DefaultSlotCount uint32 = 16384
	// SingleRegionID 是兼容阶段唯一虚拟 Region 的稳定编号。
	SingleRegionID RegionID = 1
	// InitialEpoch 是新建 Region Descriptor 的首个版本号。
	InitialEpoch Epoch = 1
)

// RegionID 在整个集群中唯一标识一个 Region。
type RegionID uint64

// Epoch 标识 Region 路由元数据的版本，后续用于拒绝过期路由。
type Epoch uint64

// Slot 是由设备 UUID 稳定计算出的逻辑分片槽位。
type Slot uint32

// Descriptor 描述一个 Region 当前负责的半开 Slot 区间及其版本。
// EndSlot 不包含在 Region 范围内，即区间语义始终是 [StartSlot, EndSlot)。
type Descriptor struct {
	RegionID  RegionID
	Epoch     Epoch
	StartSlot Slot
	EndSlot   Slot
}

// Validate 检查 Descriptor 是否能安全放入指定大小的 Slot 空间。
func (d Descriptor) Validate(slotCount uint32) error {
	if d.RegionID == 0 {
		return fmt.Errorf("region id must be positive")
	}
	if d.Epoch == 0 {
		return fmt.Errorf("region epoch must be positive")
	}
	if d.StartSlot >= d.EndSlot {
		return fmt.Errorf("region %d has invalid slot range [%d,%d)", d.RegionID, d.StartSlot, d.EndSlot)
	}
	if uint32(d.EndSlot) > slotCount {
		return fmt.Errorf("region %d end slot %d exceeds slot count %d", d.RegionID, d.EndSlot, slotCount)
	}
	return nil
}

// Contains 判断给定 Slot 是否由当前 Descriptor 负责。
func (d Descriptor) Contains(slot Slot) bool {
	return slot >= d.StartSlot && slot < d.EndSlot
}

// Route 是一次 UUID 路由的不可变结果。Descriptor 用于验证 Region/Epoch，
// Slot 用于验证请求确实落在该 Region 的所有权范围内。
type Route struct {
	Descriptor Descriptor
	Slot       Slot
}

// Resolver 把设备 UUID 映射为具体 Region Route。调用方只依赖这个窄接口，
// 因而后续可以把单 Region 实现替换为静态 ShardMap 或 Meta Region 路由。
type Resolver interface {
	Resolve(deviceUUID string) (Route, error)
}

// SingleRegionResolver 是分布式改造首阶段的兼容 Resolver：仍然计算稳定
// Slot，但把全部 Slot 都交给 Region 1，确保现在就固化未来分片的哈希语义。
type SingleRegionResolver struct {
	descriptor Descriptor
	slotCount  uint32
}

// NewSingleRegionResolver 创建覆盖完整 Slot 空间的 Region 1 Resolver。
func NewSingleRegionResolver() *SingleRegionResolver {
	return &SingleRegionResolver{
		descriptor: Descriptor{
			RegionID:  SingleRegionID,
			Epoch:     InitialEpoch,
			StartSlot: 0,
			EndSlot:   Slot(DefaultSlotCount),
		},
		slotCount: DefaultSlotCount,
	}
}

// Descriptor 返回兼容 Region 的不可变值副本。
func (r *SingleRegionResolver) Descriptor() Descriptor {
	return r.descriptor
}

// Resolve 校验 UUID、计算稳定 Slot，并返回 Region 1 的完整路由凭据。
func (r *SingleRegionResolver) Resolve(deviceUUID string) (Route, error) {
	if deviceUUID == "" {
		return Route{}, fmt.Errorf("device uuid is empty")
	}
	slot := SlotForUUID(deviceUUID, r.slotCount)
	if !r.descriptor.Contains(slot) {
		return Route{}, fmt.Errorf("slot %d is outside single region %d", slot, r.descriptor.RegionID)
	}
	return Route{Descriptor: r.descriptor, Slot: slot}, nil
}

// SlotForUUID 使用固定 FNV-1a-64 将 UUID 映射到逻辑 Slot。这里刻意不使用
// hash/maphash，避免进程随机种子或 Go 版本影响结果，也便于 C 客户端复现。
func SlotForUUID(deviceUUID string, slotCount uint32) Slot {
	if slotCount == 0 {
		return 0
	}
	const offset64 = uint64(14695981039346656037)
	const prime64 = uint64(1099511628211)
	hash := offset64
	for i := 0; i < len(deviceUUID); i++ {
		hash ^= uint64(deviceUUID[i])
		hash *= prime64
	}
	return Slot(hash % uint64(slotCount))
}
