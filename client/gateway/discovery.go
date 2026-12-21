package gateway

import (
	"Threshold/pkg/proto/pb"
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// 每个代理进程只运行一个订阅循环。业务连接只读快照，不等待控制面 RPC。
type Discovery struct {
	current atomic.Pointer[view]
	next    atomic.Uint64
}
type view struct {
	epoch     string
	version   uint64
	addresses []string
	until     time.Time
}

// Run 串行重建订阅，不允许旧流与新流同时发布。新流的第一份快照是完整基线，
// 不把不同进程生成的 Epoch 当成有大小关系的数字。
func (d *Discovery) Run(ctx context.Context, client pb.GatewayDiscoveryClient, report func(error)) {
	defer d.current.Store(nil)
	delay := time.Second
	for ctx.Err() == nil {
		received, err := d.watch(ctx, client)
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
		d.current.Store(v)
		last = v
	}
}

// 不缓存 DNS 解析出来的 Pod IP。每次新建连接时才解析选中的业务域名。
func decode(msg *pb.GatewaySnapshot, last *view) (*view, error) {
	if msg.GetEpoch() == "" || msg.Version == 0 || len(msg.Endpoints) > 9 ||
		last != nil && (msg.Epoch != last.epoch || msg.Version < last.version) {
		return nil, fmt.Errorf("invalid discovery revision")
	}
	v := &view{epoch: msg.Epoch, version: msg.Version, until: time.Now().Add(time.Minute)}
	seen := map[uint64]bool{}
	for _, node := range msg.Endpoints {
		host, port, e := net.SplitHostPort(node.GetAddress())
		n, err := strconv.ParseUint(port, 10, 16)
		if e != nil || err != nil || n == 0 || host == "" || strings.ContainsAny(host, " /@:\\") || node.GetMemberId() == 0 || seen[node.MemberId] {
			return nil, fmt.Errorf("invalid discovery endpoint")
		}
		seen[node.MemberId] = true
		v.addresses = append(v.addresses, node.Address)
	}
	if last != nil && last.version == v.version && strings.Join(last.addresses, ",") != strings.Join(v.addresses, ",") {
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
	host, port, _ := net.SplitHostPort(addr)
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, ErrUnavailable
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	return (Manager{Source: Static(netip.AddrPortFrom(ips[0].Unmap(), uint16(n)))}).Pick(local, target)
}
