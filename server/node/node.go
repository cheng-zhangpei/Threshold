package node

import (
	"Threshold/pkg/sharding"
	"Threshold/pkg/types"
	"Threshold/server/consensus"
	"Threshold/server/fingerprint"
	"Threshold/server/region"
	"Threshold/server/security"
	"context"
	"errors"
	"fmt"
	"sync"
)

// ErrFingerprintRejected 允许 Listener 区分普通路由错误与指纹安全拒绝，
// 从而生成正确的状态码、审计和告警。
var ErrFingerprintRejected = errors.New("fingerprint rejected")

// Config 包含 Node 进程级身份。NodeID 在分布式模式下必须稳定持久化。
type Config struct {
	NodeID string
	// ControlPlane is optional. A successfully constructed Node owns its
	// lifecycle. Main does not attach it until transport and materialization
	// have been wired; supplying it is not itself a distributed serving gate.
	ControlPlane *consensus.Group
}

// StreamRequest 汇总建立 StreamSession 前所需的客户端身份、目标和指纹。
// 它只描述连接准入，不携带后续业务字节。
type StreamRequest struct {
	ConnID      string
	DeviceUUID  string
	Target      string
	Fingerprint types.DeviceFingerprint
}

// StreamPlan 是 Node 完成 Region 准入和 SR 路由后的不可变连接计划。
// Listener 应使用其中的 Target 建立专属目标连接，不能再次自行解析路由。
type StreamPlan struct {
	Route  sharding.Route
	Target string
	AppID  string
	Match  fingerprint.MatchResult
}

// Node 持有进程级接入依赖和本机 Region 目录。Region 只拥有设备一致性状态；
// Security Runtime 及其连接池属于 Node，由所有 Region 共享而不复制。
type Node struct {
	id           string
	resolver     sharding.Resolver
	regions      map[sharding.RegionID]region.Store
	runtime      security.Runtime
	controlPlane *consensus.Group
	closeOnce    sync.Once
	closeErr     error
	policyGate   func(context.Context) error
}

// New 创建 Node 并一次性构建不可变的本地 Region 目录。当前阶段不允许运行
// 时增删 Region；后续生命周期管理器接入时应通过受控方法更新目录。
func New(cfg Config, resolver sharding.Resolver, regions []region.Store, runtime security.Runtime) (*Node, error) {
	if cfg.NodeID == "" {
		return nil, fmt.Errorf("node id is empty")
	}
	if resolver == nil {
		return nil, fmt.Errorf("node resolver is nil")
	}
	regionMap := make(map[sharding.RegionID]region.Store, len(regions))
	for _, store := range regions {
		if store == nil {
			return nil, fmt.Errorf("node region store is nil")
		}
		// Descriptor 是 Store 的所有权声明。Node 启动时集中校验并拒绝重复
		// RegionID，避免请求运行到一半才发现目录存在歧义。
		descriptor := store.Descriptor()
		if err := descriptor.Validate(sharding.DefaultSlotCount); err != nil {
			return nil, fmt.Errorf("node region descriptor: %w", err)
		}
		if _, exists := regionMap[descriptor.RegionID]; exists {
			return nil, fmt.Errorf("duplicate region %d", descriptor.RegionID)
		}
		regionMap[descriptor.RegionID] = store
	}
	if len(regionMap) == 0 {
		return nil, fmt.Errorf("node has no regions")
	}
	return &Node{id: cfg.NodeID, resolver: resolver, regions: regionMap, runtime: runtime, controlPlane: cfg.ControlPlane}, nil
}

// ID 返回 Node 的稳定身份。
func (n *Node) ID() string { return n.id }

// Runtime 返回 Node 共享的 Security Runtime。当前用于兼容尚未迁移到 Node
// 接口的 gRPC 装配；Region 不应直接获取或持有该实例。
func (n *Node) Runtime() security.Runtime { return n.runtime }

// AuthorizeStream 按固定顺序完成 Resolver → Region 指纹准入 → SR RoutePlan。
// Region 拒绝后绝不能调用 SR；整个方法成功前 Listener 也不能连接目标地址。
func (n *Node) AuthorizeStream(ctx context.Context, req StreamRequest) (*StreamPlan, error) {
	if ctx == nil {
		return nil, fmt.Errorf("stream context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n.policyGate != nil {
		if err := n.policyGate(ctx); err != nil {
			return nil, fmt.Errorf("node policy freshness: %w", err)
		}
	}
	if req.DeviceUUID == "" {
		return nil, fmt.Errorf("device UUID is empty")
	}
	if req.Fingerprint.UUID == nil || *req.Fingerprint.UUID != req.DeviceUUID {
		return nil, fmt.Errorf("fingerprint UUID does not match stream device UUID")
	}
	// Resolver 只决定“应该去哪个 Region”；本 Node 是否真的承载该 Region
	// 由下面的本地目录独立判断。未来远程路由也从这个边界接入。
	route, err := n.resolver.Resolve(req.DeviceUUID)
	if err != nil {
		return nil, fmt.Errorf("resolve region: %w", err)
	}
	store, ok := n.regions[route.Descriptor.RegionID]
	if !ok {
		return nil, fmt.Errorf("region %d is not hosted by node %s", route.Descriptor.RegionID, n.id)
	}
	match, err := store.Match(ctx, route, req.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("region %d match: %w", route.Descriptor.RegionID, err)
	}
	if !match.Matched {
		return nil, fmt.Errorf("%w in region %d", ErrFingerprintRejected, route.Descriptor.RegionID)
	}

	// SR 是 Node 级共享资源，只在 Region 已确认设备身份后生成连接级计划。
	// 返回的是值拷贝，后续 Runtime Reload 不改变已经建立的 StreamSession。
	target := req.Target
	appID := "direct"
	if n.runtime != nil {
		planner, ok := n.runtime.(security.StreamPlanner)
		if !ok {
			return nil, fmt.Errorf("node security runtime does not support stream planning")
		}
		securityPlan, err := planner.PlanStream(&security.StreamRequest{
			ConnID: req.ConnID, DeviceUUID: req.DeviceUUID, Target: req.Target,
		})
		if err != nil {
			return nil, fmt.Errorf("security runtime plan: %w", err)
		}
		if securityPlan == nil || securityPlan.Target == "" {
			return nil, fmt.Errorf("security runtime returned an empty stream plan")
		}
		target = securityPlan.Target
		appID = securityPlan.AppID
	}
	if target == "" {
		return nil, fmt.Errorf("stream target is empty")
	}
	return &StreamPlan{Route: route, Target: target, AppID: appID, Match: match}, nil
}

// SetPolicyGate is startup-only and must run before accepting connections.
func (n *Node) SetPolicyGate(gate func(context.Context) error) { n.policyGate = gate }

// SyncPolicy applies the configured business-admission policy. Strict mode
// waits for quorum/publication; relaxed mode uses a complete local generation.
// This is not the management/readiness Sync API and does not mutate membership.
func (n *Node) SyncPolicy(ctx context.Context) error {
	if n.policyGate != nil {
		return n.policyGate(ctx)
	}
	return nil
}

// Close 只关闭一次 Node 控制面 Group 和共享 Runtime，防止多个 Region 重复释放同一个池。
// 首次关闭产生的错误会稳定返回给所有后续调用者。
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		if n.controlPlane != nil {
			n.closeErr = n.controlPlane.Close()
		}
		if closer, ok := n.runtime.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil {
				n.closeErr = errors.Join(n.closeErr, err)
			}
		}
	})
	return n.closeErr
}
