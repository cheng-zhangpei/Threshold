// Package navigator 为新连接分配集群，不参与网关内的逐连接选址。
package navigator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"Threshold/pkg/proto/pb"
)

type Config struct {
	Clusters []Cluster `yaml:"clusters"`
	Grants   []Grant   `yaml:"grants"`
	Admins   []string  `yaml:"admins"`
}

type Cluster struct {
	ID            string `yaml:"id"`
	Region        string `yaml:"region"`
	Zone          string `yaml:"zone"`
	Discovery     string `yaml:"discovery"`
	DiscoveryName string `yaml:"discoveryName"`
	GatewayName   string `yaml:"gatewayName"`
	// 允许 Navigator 与客户端从不同网络访问同一个控制面。
	WatchAddress string `yaml:"watchAddress"`
}

type Grant struct {
	Fingerprint string   `yaml:"fingerprint"`
	Target      string   `yaml:"target"`
	Region      string   `yaml:"region"`
	Zone        string   `yaml:"zone"`
	Clusters    []string `yaml:"clusters"`
}

type Node struct {
	ID        string    `json:"id"`
	Address   string    `json:"address"`
	Capacity  uint64    `json:"capacity"`
	Occupied  uint64    `json:"occupied"`
	Active    uint64    `json:"active"`
	Bytes     uint64    `json:"bytesPerSecond"`
	Bandwidth uint64    `json:"bandwidth"`
	SampledAt time.Time `json:"sampledAt,omitzero"`
	Fresh     bool      `json:"fresh"`
}

type Report struct {
	ID        string    `json:"id"`
	Region    string    `json:"region"`
	Zone      string    `json:"zone"`
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
	Error     string    `json:"error,omitempty"`
	Pressure  *float64  `json:"pressure"`
	Capacity  uint64    `json:"capacity"`
	Occupied  uint64    `json:"occupied"`
	Active    uint64    `json:"active"`
	Bytes     uint64    `json:"bytesPerSecond"`
	Coverage  float64   `json:"coverage"`
	Nodes     []Node    `json:"nodes"`
}

type sample struct {
	snap    *pb.GatewaySnapshot
	at      time.Time
	offline bool
}
type Catalog struct {
	cfg     Config
	mu      sync.RWMutex
	samples map[string]sample
}

func fingerprintOK(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}

func validAddress(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	p, e := strconv.ParseUint(port, 10, 16)
	return err == nil && e == nil && p > 0 && host != "" && !strings.ContainsAny(host, " /?#@\\\t\r\n")
}

func New(cfg Config) (*Catalog, error) {
	ids := map[string]bool{}
	if len(cfg.Clusters) == 0 {
		return nil, fmt.Errorf("empty cluster catalog")
	}
	for _, c := range cfg.Clusters {
		if c.ID == "" || ids[c.ID] || c.Region == "" || c.Zone == "" || c.DiscoveryName == "" || c.GatewayName == "" || !validAddress(c.Discovery) || c.WatchAddress != "" && !validAddress(c.WatchAddress) {
			return nil, fmt.Errorf("invalid or duplicate cluster %q", c.ID)
		}
		ids[c.ID] = true
	}
	for _, admin := range cfg.Admins {
		if !fingerprintOK(admin) {
			return nil, fmt.Errorf("invalid admin fingerprint")
		}
	}
	seen := map[string]bool{}
	for _, g := range cfg.Grants {
		addr, err := netip.ParseAddrPort(g.Target)
		k := g.Fingerprint + "/" + g.Target
		if err != nil || !addr.Addr().Is4() || addr.Port() == 0 || !fingerprintOK(g.Fingerprint) || seen[k] || len(g.Clusters) == 0 || g.Zone != "" && g.Region == "" {
			return nil, fmt.Errorf("invalid or duplicate device target grant")
		}
		seen[k] = true
		for _, id := range g.Clusters {
			if !ids[id] {
				return nil, fmt.Errorf("unknown cluster %q", id)
			}
		}
	}
	return &Catalog{cfg: cfg, samples: make(map[string]sample)}, nil
}

// Watch 返回完整快照。先验证整表，再一次替换；明确空名单必须立即生效。
func (c *Catalog) accept(id string, s *pb.GatewaySnapshot, now time.Time) error {
	if s.GetEpoch() == "" || s.Version == 0 || len(s.Endpoints) > 9 {
		return fmt.Errorf("invalid topology")
	}
	ids := map[uint64]bool{}
	addresses := map[string]bool{}
	for _, n := range s.Endpoints {
		if n.GetMemberId() == 0 || ids[n.MemberId] || addresses[n.Address] || !validAddress(n.Address) {
			return fmt.Errorf("invalid endpoint")
		}
		ids[n.MemberId] = true
		addresses[n.Address] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.samples[id].snap
	if old != nil && old.Epoch == s.Epoch && s.Version < old.Version {
		return fmt.Errorf("topology regression")
	}
	c.samples[id] = sample{snap: s, at: now}
	return nil
}

// 每次读取都按原始采样时间重算有效性；拓扑心跳不能给旧负载续期。
func summarize(cl Cluster, s sample, now time.Time) Report {
	r := Report{ID: cl.ID, Region: cl.Region, Zone: cl.Zone, UpdatedAt: s.at, Nodes: []Node{}}
	switch {
	case s.snap == nil:
		r.Error = "尚未收到拓扑"
	case s.offline:
		r.Error = "发现流断开"
	case now.Sub(s.at) >= time.Minute:
		r.Error = "拓扑过期"
	case len(s.snap.Endpoints) == 0:
		r.Error = "无可用入口"
	}
	var fresh int
	var budget, traffic float64
	for _, ep := range s.snap.GetEndpoints() {
		n := Node{ID: strconv.FormatUint(ep.MemberId, 10), Address: ep.Address}
		if l := ep.Load; l != nil {
			n.SampledAt = time.UnixMilli(l.SampledUnixMs)
			n.Capacity, n.Occupied, n.Active = l.Capacity, l.Occupied, l.Active_10S
			n.Bytes, n.Bandwidth = l.BytesPerSecond, l.BandwidthBytesPerSecond
			age := now.Sub(n.SampledAt)
			n.Fresh = r.Error == "" && age >= -2*time.Second && age < 15*time.Second && n.Capacity > 0 && n.Active <= n.Occupied && n.Occupied <= n.Capacity
			if n.Fresh {
				fresh++
				r.Capacity += n.Capacity
				r.Occupied += n.Occupied
				r.Active += n.Active
				r.Bytes += n.Bytes
				if n.Bandwidth > 0 {
					budget += float64(n.Bandwidth)
					traffic += float64(n.Bytes)
				}
			}
		}
		r.Nodes = append(r.Nodes, n)
	}
	if len(r.Nodes) > 0 {
		r.Coverage = float64(fresh) / float64(len(r.Nodes))
	}
	if r.Capacity > 0 {
		p := float64(r.Occupied) / float64(r.Capacity)
		if budget > 0 {
			p = math.Max(p, traffic/budget)
		}
		r.Pressure = &p
	}
	return r
}

func (c *Catalog) Reports(now time.Time) []Report {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Report, 0, len(c.cfg.Clusters))
	for _, cl := range c.cfg.Clusters {
		out = append(out, summarize(cl, c.samples[cl.ID], now))
	}
	return out
}

// 授权和可用性是硬约束。优先选择观测完整且未过热的集群，随后比较
// 业务后端与网关的位置、聚合压力。最后按身份稳定打散同分候选。
func (c *Catalog) choose(fp, target string, now time.Time) (Cluster, bool) {
	var grant Grant
	for _, g := range c.cfg.Grants {
		if fp == g.Fingerprint && target == g.Target {
			grant = g
			break
		}
	}
	var best Cluster
	var rank int
	var score float64
	var salt string
	for i, r := range c.Reports(now) {
		if !slices.Contains(grant.Clusters, r.ID) || r.Error != "" || r.Capacity > 0 && r.Occupied >= r.Capacity {
			continue
		}
		p := 1.0
		if r.Pressure != nil {
			p = *r.Pressure
		}
		tier := 0
		if r.Coverage < 1 {
			tier = 2
		} else if p >= 0.9 {
			tier = 1
		}
		locality := 0
		if grant.Region != "" && r.Region != grant.Region {
			locality = 2
		} else if grant.Zone != "" && r.Zone != grant.Zone {
			locality = 1
		}
		k := tier*3 + locality
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(fp+"/"+target+"/"+r.ID)))
		if best.ID == "" || k < rank || k == rank && (p < score || p == score && hash < salt) {
			best, rank, score, salt = c.cfg.Clusters[i], k, p, hash
		}
	}
	return best, best.ID != ""
}
