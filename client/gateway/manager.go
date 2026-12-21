// Package gateway 只为新连接选择 Threshold 入口，不处理业务数据。
package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

// Provider 返回当前可用的本地视图。多个连接可能同时调用 Snapshot，
// 实现方不能原地修改已返回的切片，也不能为每条连接向控制面发 RPC。
// 将来的订阅连接由后台独立维护；缓存放在哪一层不影响选址接口。
type Provider interface {
	Snapshot() []netip.AddrPort
}

type Manager struct {
	Source    Provider
	Discovery *Discovery
}

// Resolve 将静态入口与动态订阅隔离。订阅断开时不回退到已撤销的静态地址。
func (m Manager) Resolve(ctx context.Context, local, target netip.AddrPort) (netip.AddrPort, error) {
	if m.Discovery != nil {
		return m.Discovery.Pick(ctx, local, target)
	}
	return m.Pick(local, target)
}

// Static 沿用现有 -gateway 参数，无需启动发现服务。
type Static netip.AddrPort

func (s Static) Snapshot() []netip.AddrPort {
	return []netip.AddrPort{netip.AddrPort(s)}
}

var ErrUnavailable = errors.New("没有可用的 Threshold 网关")

// Pick 每次建连只读一次快照。返回地址的值拷贝，后续更新不改变已建立的会话。
// 目前只有单节点模式；多节点必须先明确选择策略，不能默认把流量全给第一个节点。
func (m Manager) Pick(local, target netip.AddrPort) (netip.AddrPort, error) {
	if m.Source == nil {
		return netip.AddrPort{}, ErrUnavailable
	}
	nodes := m.Source.Snapshot()
	switch len(nodes) {
	case 0:
		return netip.AddrPort{}, ErrUnavailable
	case 1:
		addr := nodes[0]
		if !addr.Addr().Is4() || addr.Addr().IsUnspecified() || addr.Port() == 0 || addr == local || addr == target {
			return netip.AddrPort{}, fmt.Errorf("无效或回环的网关地址: %s", addr)
		}
		return addr, nil
	default:
		return netip.AddrPort{}, fmt.Errorf("暂不支持多网关选择: %d 个节点", len(nodes))
	}
}
