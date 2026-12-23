package discovery

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Replace 接收同一个集群、同一类客户端的完整业务入口列表。
// 上游必须串行交付，并已排除未就绪、未晋升或正在退役的节点。
// 读取失败时不要调用；显式空列表才表示没有任何可用入口。
func (h *Hub) Replace(endpoints []Endpoint) error {
	return h.ReplaceTopology(endpoints, 0)
}

// 版本仅在同一 CR UID 内比较。换 UID 或撤回时由上游先 Replace(nil)。
func (h *Hub) ReplaceTopology(endpoints []Endpoint, version uint64) error {
	nodes := make([]Endpoint, 0, len(endpoints))
	ids := make(map[uint64]bool)
	seen := make(map[string]bool)
	for _, ep := range endpoints {
		addr, err := canonical(ep.Address)
		if err != nil || ep.ID == 0 || ids[ep.ID] || seen[addr] {
			return fmt.Errorf("discovery: 成员 %d 的身份或业务地址无效或重复: %q", ep.ID, ep.Address)
		}
		ids[ep.ID], seen[addr] = true, true
		nodes = append(nodes, Endpoint{ID: ep.ID, Address: addr})
	}
	// 校验整个列表后再发布，任何一个错误都不能覆盖上一份可用快照。
	var conflict error
	h.update(func(s *resourceStore) bool {
		if version != 0 && version <= s.current.SourceVersion {
			if version < s.current.SourceVersion || len(nodes) != len(s.current.nodes) {
				conflict = fmt.Errorf("discovery: stale or conflicting topology version %d", version)
				return false
			}
			for _, ep := range nodes {
				if !slices.Contains(s.current.nodes, ep) {
					conflict = fmt.Errorf("discovery: conflicting topology version %d", version)
					break
				}
			}
			return false
		}
		return s.replaceTopology(nodes, version)
	})
	return conflict
}

// 不在控制面解析 DNS，避免把集群内部解析到的 Pod IP 下发给外部客户端。
func canonical(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || n == 0 || host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid address")
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
			return "", fmt.Errorf("invalid IPv4")
		}
	} else {
		if strings.Trim(host, "0123456789.") == "" {
			return "", fmt.Errorf("invalid numeric address")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", fmt.Errorf("invalid DNS label")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
					return "", fmt.Errorf("invalid DNS character")
				}
			}
		}
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.FormatUint(n, 10)), nil
}
