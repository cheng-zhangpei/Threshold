package upstream

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// ============================================================
// 1.1 域名/URI/IP 路由切分
//
// 匹配优先级（Resolve）：
//   1. 域名精确匹配
//   2. 域名通配符匹配 (*.example.com)
//   3. 路径前缀匹配 (/api/a/*)
//
// 匹配优先级（ResolveByTarget）：
//   1. Backend 精确匹配
//   2. Subnet CIDR 匹配
// ============================================================

type AppConfig struct {
	ID       string         `yaml:"id"`
	Domains  []string       `yaml:"domains"`  // 域名（支持通配符 *.example.com）
	Paths    []string       `yaml:"paths"`    // 路径前缀
	Backends []string       `yaml:"backends"` // 后端地址（IP:port 或 domain:port）
	Subnet   string         `yaml:"subnet"`   // 子网 CIDR (如 10.0.1.0/24)
	LBPolicy string         `yaml:"lb_policy"`
	Pool     *AppPoolConfig `yaml:"pool"`
}

type UpstreamConfig struct {
	Apps []AppConfig `yaml:"apps"`
}

type Router struct {
	mu   sync.RWMutex
	apps []AppConfig
	// 缓存解析后的 CIDR，避免每次匹配都解析
	subnetCache map[string]*net.IPNet // appID → parsed subnet
}

func NewRouter(cfg *UpstreamConfig) (*Router, error) {
	if cfg == nil || len(cfg.Apps) == 0 {
		return &Router{subnetCache: make(map[string]*net.IPNet)}, nil
	}
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}

	cache := make(map[string]*net.IPNet, len(cfg.Apps))
	for _, app := range cfg.Apps {
		if app.Subnet != "" {
			_, ipNet, err := net.ParseCIDR(app.Subnet)
			if err != nil {
				return nil, fmt.Errorf("upstream: app %q invalid subnet %q: %w", app.ID, app.Subnet, err)
			}
			cache[app.ID] = ipNet
		}
	}

	return &Router{apps: cfg.Apps, subnetCache: cache}, nil
}

func ValidateConfig(cfg *UpstreamConfig) error {
	if cfg == nil {
		return nil
	}

	seenIDs := make(map[string]bool)
	seenBackends := make(map[string]string)
	seenDomains := make(map[string]string)

	for _, app := range cfg.Apps {
		if app.ID == "" {
			return fmt.Errorf("upstream: app ID is empty")
		}
		if seenIDs[app.ID] {
			return fmt.Errorf("upstream: duplicate app ID %q", app.ID)
		}
		seenIDs[app.ID] = true

		if len(app.Backends) == 0 {
			return fmt.Errorf("upstream: app %q has no backends", app.ID)
		}

		if len(app.Domains) == 0 && len(app.Paths) == 0 && app.Subnet == "" {
			return fmt.Errorf("upstream: app %q has no domains, paths, or subnet", app.ID)
		}

		// 校验 Subnet 格式
		if app.Subnet != "" {
			if _, _, err := net.ParseCIDR(app.Subnet); err != nil {
				return fmt.Errorf("upstream: app %q invalid subnet %q: %w", app.ID, app.Subnet, err)
			}
		}

		for _, backend := range app.Backends {
			if existing, ok := seenBackends[backend]; ok {
				return fmt.Errorf("upstream: backend %q of app %q conflicts with app %q",
					backend, app.ID, existing)
			}
			seenBackends[backend] = app.ID
		}

		for _, domain := range app.Domains {
			domainLower := strings.ToLower(domain)
			if strings.HasPrefix(domainLower, "*.") {
				continue
			}
			if existing, ok := seenDomains[domainLower]; ok {
				return fmt.Errorf("upstream: domain %q of app %q conflicts with app %q",
					domain, app.ID, existing)
			}
			seenDomains[domainLower] = app.ID
		}
	}

	return nil
}

// Resolve 根据 Host 和 Path 解析目标 App
func (r *Router) Resolve(host, path string) (*AppConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if len(r.apps) == 0 {
		return nil, fmt.Errorf("no upstream configured")
	}

	hostLower := strings.ToLower(host)

	// 1. 域名精确匹配
	for i := range r.apps {
		for _, domain := range r.apps[i].Domains {
			if !strings.HasPrefix(domain, "*.") && strings.ToLower(domain) == hostLower {
				return &r.apps[i], nil
			}
		}
	}

	// 2. 域名通配符匹配
	for i := range r.apps {
		for _, domain := range r.apps[i].Domains {
			if matchWildcardDomain(hostLower, domain) {
				return &r.apps[i], nil
			}
		}
	}

	// 3. 路径前缀匹配
	for i := range r.apps {
		for _, p := range r.apps[i].Paths {
			if matchPath(path, p) {
				return &r.apps[i], nil
			}
		}
	}

	return nil, fmt.Errorf("no upstream for host=%s path=%s", host, path)
}

// ResolveByTarget 根据目标地址解析（非 HTTP 协议用）
// 优先级：Backend 精确匹配 > Subnet CIDR 匹配
func (r *Router) ResolveByTarget(target string) (*AppConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// 1. Backend 精确匹配
	for i := range r.apps {
		for _, backend := range r.apps[i].Backends {
			if backend == target {
				return &r.apps[i], nil
			}
		}
	}

	// 2. Subnet CIDR 匹配
	targetIP := extractIP(target)
	if targetIP != nil {
		for i := range r.apps {
			if ipNet, ok := r.subnetCache[r.apps[i].ID]; ok {
				if ipNet.Contains(targetIP) {
					return &r.apps[i], nil
				}
			}
		}
	}

	return nil, fmt.Errorf("no upstream for target=%s", target)
}

// Apps 返回当前所有 App 配置的快照
func (r *Router) Apps() []AppConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]AppConfig, len(r.apps))
	copy(result, r.apps)
	return result
}

// Reload 热加载路由配置
func (r *Router) Reload(cfg *UpstreamConfig) error {
	if cfg == nil {
		return fmt.Errorf("upstream: nil config")
	}
	if err := ValidateConfig(cfg); err != nil {
		return err
	}

	cache := make(map[string]*net.IPNet, len(cfg.Apps))
	for _, app := range cfg.Apps {
		if app.Subnet != "" {
			_, ipNet, err := net.ParseCIDR(app.Subnet)
			if err != nil {
				return fmt.Errorf("upstream: app %q invalid subnet %q: %w", app.ID, app.Subnet, err)
			}
			cache[app.ID] = ipNet
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.apps = cfg.Apps
	r.subnetCache = cache
	return nil
}

// ============================================================
// 辅助函数
// ============================================================

// extractIP 从 "host:port" 或 "host" 中提取 IP
func extractIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr // 可能没有 port
	}
	return net.ParseIP(host)
}

func matchWildcardDomain(host, pattern string) bool {
	patternLower := strings.ToLower(pattern)
	if !strings.HasPrefix(patternLower, "*.") {
		return false
	}
	suffix := patternLower[1:]
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	remaining := host[:len(host)-len(suffix)]
	return remaining != "" && !strings.Contains(remaining, ".")
}

func matchPath(path, pattern string) bool {
	if pattern == "*" {
		return true
	}
	if pattern == path {
		return true
	}
	if !strings.HasSuffix(pattern, "/*") {
		return path == pattern
	}
	prefix := strings.TrimSuffix(pattern, "*")
	return strings.HasPrefix(path, prefix)
}
