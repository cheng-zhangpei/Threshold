package region

import (
	"Threshold/pkg/sharding"
	"Threshold/pkg/types"
	"Threshold/server/fingerprint"
	"context"
	"fmt"
)

// FingerprintMatcher 是 LocalRegion 对旧 fingerprint.Tree 的最小依赖面。
// 兼容层不接管旧 Tree 的 Bolt/WAL 持久化，只在调用前增加 Region 所有权校验。
type FingerprintMatcher interface {
	Match(fp types.DeviceFingerprint) fingerprint.MatchResult
}

// Store 是 Node 访问 Region 的数据面契约。后续 LocalRegion 与 RaftRegion
// 都应实现该接口，使上层准入链路不感知一致性实现的切换。
type Store interface {
	Descriptor() sharding.Descriptor
	Match(ctx context.Context, route sharding.Route, fp types.DeviceFingerprint) (fingerprint.MatchResult, error)
}

// LocalRegion 是旧 fingerprint.Tree 的单 Region 兼容适配器。它为现有本地
// 数据增加 Region/Epoch/Slot 所有权边界，但不改变任何持久化格式。
type LocalRegion struct {
	descriptor sharding.Descriptor
	matcher    FingerprintMatcher
}

// NewLocalRegion 校验 Region 元数据和旧匹配器依赖，构造只读准入适配器。
func NewLocalRegion(descriptor sharding.Descriptor, matcher FingerprintMatcher) (*LocalRegion, error) {
	if err := descriptor.Validate(sharding.DefaultSlotCount); err != nil {
		return nil, err
	}
	if matcher == nil {
		return nil, fmt.Errorf("region %d fingerprint matcher is nil", descriptor.RegionID)
	}
	return &LocalRegion{descriptor: descriptor, matcher: matcher}, nil
}

// Descriptor 返回该 Region 当前负责的路由元数据值副本。
func (r *LocalRegion) Descriptor() sharding.Descriptor {
	return r.descriptor
}

// Match 在访问指纹树前验证完整路由凭据。Descriptor、区间以及 UUID 重算
// Slot 必须同时一致；任一不一致都 fail-closed，不能继续执行安全判定。
func (r *LocalRegion) Match(ctx context.Context, route sharding.Route, fp types.DeviceFingerprint) (fingerprint.MatchResult, error) {
	if ctx == nil {
		return fingerprint.MatchResult{}, fmt.Errorf("region match context is nil")
	}
	if err := ctx.Err(); err != nil {
		return fingerprint.MatchResult{}, err
	}
	if route.Descriptor != r.descriptor {
		return fingerprint.MatchResult{}, fmt.Errorf("route descriptor %+v does not match local descriptor %+v", route.Descriptor, r.descriptor)
	}
	if !r.descriptor.Contains(route.Slot) {
		return fingerprint.MatchResult{}, fmt.Errorf("slot %d is outside region %d range", route.Slot, r.descriptor.RegionID)
	}
	if fp.UUID == nil || *fp.UUID == "" {
		return fingerprint.MatchResult{}, fmt.Errorf("fingerprint UUID is empty")
	}
	// 不信任调用方携带的 Slot：从指纹 UUID 重新计算，防止请求被错误或
	// 恶意地投递给不拥有该设备的 Region。
	actualSlot := sharding.SlotForUUID(*fp.UUID, sharding.DefaultSlotCount)
	if actualSlot != route.Slot {
		return fingerprint.MatchResult{}, fmt.Errorf("route slot %d does not match UUID slot %d", route.Slot, actualSlot)
	}
	return r.matcher.Match(fp), nil
}
