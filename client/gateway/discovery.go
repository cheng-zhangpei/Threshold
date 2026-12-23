package gateway

import (
	"Threshold/pkg/proto/pb"
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// 每个代理进程只运行一个订阅循环。业务连接只读快照，不等待控制面 RPC。
type Discovery struct {
	admission *Admission
	current   atomic.Pointer[view]
	next      atomic.Uint64
}
type view struct {
	openAtSample map[uint64]int
	loads        map[uint64]Load
	ids          []uint64
	epoch        string
	version      uint64
	addresses    []string
	until        time.Time
}

// Load 是单个网关的只读采样。无样本与“空闲”必须区分。
type Load struct {
	Capacity, Occupied, Active10s           uint64
	BytesPerSecond, BandwidthBytesPerSecond uint64
	SampledAt                               time.Time
}

func (d *Discovery) Load(memberID uint64) (Load, bool) {
	v := d.current.Load()
	now := time.Now()
	if v == nil || !now.Before(v.until) {
		return Load{}, false
	}
	return v.fresh(memberID, now)
}

func (v *view) fresh(memberID uint64, now time.Time) (Load, bool) {
	l, ok := v.loads[memberID]
	if !ok || now.Sub(l.SampledAt) >= 15*time.Second || l.SampledAt.After(now.Add(2*time.Second)) {
		return Load{}, false
	}
	return l, true
}

// Run 串行重建订阅，不允许旧流与新流同时发布。新流的第一份快照是完整基线，
// 不把不同进程生成的 Epoch 当成有大小关系的数字。
func (d *Discovery) Run(ctx context.Context, client pb.GatewayDiscoveryClient, report func(error)) {
	d.run(ctx, func(ctx context.Context) (bool, error) { return d.watch(ctx, client) }, report)
}

func (d *Discovery) run(ctx context.Context, watch func(context.Context) (bool, error), report func(error)) {
	defer d.current.Store(nil)
	delay := time.Second
	for ctx.Err() == nil {
		received, err := watch(ctx)
		if ctx.Err() != nil {
			return
		}
		if report != nil {
			report(err)
		}
		if received {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay/2 + rand.N(delay/2)):
		}
		delay = min(30*time.Second, delay*2)
	}
}

func (d *Discovery) watch(parent context.Context, client pb.GatewayDiscoveryClient) (bool, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	timer := time.AfterFunc(time.Minute, cancel)
	defer timer.Stop()
	stream, err := client.Watch(ctx, &pb.WatchGatewaysRequest{})
	if err != nil {
		return false, err
	}
	var last *view
	for {
		msg, err := stream.Recv()
		if err != nil {
			return last != nil, err
		}
		v, err := decode(msg, last)
		if err != nil {
			return last != nil, err
		}
		if !timer.Reset(time.Minute) || ctx.Err() != nil {
			return last != nil, context.DeadlineExceeded
		}
		d.publish(v)
		last = v
	}
}

// 使用同一份本地账本。在收到采样时而非下一次选址时记下 Open。
// 同一份快照的心跳或断线重连不重置基线，避免抹掉本轮新增的连接。
func NewDiscovery(a *Admission) *Discovery { return &Discovery{admission: a} }

func (d *Discovery) publish(v *view) {
	if a := d.admission; a != nil {
		a.book.Lock()
		defer a.book.Unlock()
		old := d.current.Load()
		v.openAtSample = make(map[uint64]int, len(v.loads))
		for id, l := range v.loads {
			base := a.usage[id].Open
			if old != nil && old.epoch == v.epoch && old.loads[id].SampledAt.Equal(l.SampledAt) {
				base = old.openAtSample[id]
			}
			v.openAtSample[id] = base
		}
	}
	d.current.Store(v)
}

// 不缓存 DNS 解析出来的 Pod IP。每次新建连接时才解析选中的业务域名。
func decode(msg *pb.GatewaySnapshot, last *view) (*view, error) {
	if msg.GetEpoch() == "" || msg.Version == 0 || len(msg.Endpoints) > 9 ||
		last != nil && (msg.Epoch != last.epoch || msg.Version < last.version) {
		return nil, fmt.Errorf("invalid discovery revision")
	}
	v := &view{epoch: msg.Epoch, version: msg.Version, until: time.Now().Add(time.Minute)}
	seen := map[uint64]bool{}
	v.loads = make(map[uint64]Load)
	for _, node := range msg.Endpoints {
		host, port, e := net.SplitHostPort(node.GetAddress())
		n, err := strconv.ParseUint(port, 10, 16)
		if e != nil || err != nil || n == 0 || host == "" || strings.ContainsAny(host, " /@:\\") || node.GetMemberId() == 0 || seen[node.MemberId] {
			return nil, fmt.Errorf("invalid discovery endpoint")
		}
		seen[node.MemberId] = true
		v.ids = append(v.ids, node.MemberId)
		if l := node.Load; l != nil && l.Capacity > 0 && l.Occupied <= l.Capacity && l.Active_10S <= l.Occupied {
			v.loads[node.MemberId] = Load{Capacity: l.Capacity, Occupied: l.Occupied, Active10s: l.Active_10S, SampledAt: time.UnixMilli(l.SampledUnixMs), BytesPerSecond: l.BytesPerSecond, BandwidthBytesPerSecond: l.BandwidthBytesPerSecond}
		}
		v.addresses = append(v.addresses, node.Address)
	}
	if last != nil && last.version == v.version && (!slices.Equal(last.ids, v.ids) || !slices.Equal(last.addresses, v.addresses)) {
		return nil, fmt.Errorf("discovery snapshot changed without revision")
	}
	return v, nil
}

// 只做等权轮询，不读 Raft、负载或流量权重。失败不重放已交给网关的请求。
func (d *Discovery) Pick(ctx context.Context, local, target netip.AddrPort) (netip.AddrPort, error) {
	v := d.current.Load()
	if v == nil || !time.Now().Before(v.until) || len(v.addresses) == 0 {
		return netip.AddrPort{}, ErrUnavailable
	}
	addr := v.addresses[(d.next.Add(1)-1)%uint64(len(v.addresses))]
	return resolveAddress(ctx, addr, local, target)
}

func resolveAddress(ctx context.Context, addr string, local, target netip.AddrPort) (netip.AddrPort, error) {
	host, port, _ := net.SplitHostPort(addr)
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, ErrUnavailable
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	return (Manager{Source: Static(netip.AddrPortFrom(ips[0].Unmap(), uint16(n)))}).Pick(local, target)
}
