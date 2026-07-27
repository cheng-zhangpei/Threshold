package upstream

import (
	"fmt"
	"strings"
	"sync"
)

// ============================================================
// 1.1 域名/URI 路由切分
// ============================================================

type AppConfig struct {
	ID      string   `yaml:"id"`
	Domains []string `yaml:"domains"`
	Paths   []string `yaml:"paths"`
	Backend string   `yaml:"backend"`
	Subnet  string   `yaml:"subnet"`
}

type UpstreamConfig struct {
	Apps []AppConfig `yaml:"apps"`
}

type Router struct {
	mu   sync.RWMutex
	apps []AppConfig // 一个App代表的是一个集群，就是一个subnet
}

// NewRouter 创建 Router，启动时校验配置合法性。
// 校验规则：
//   - 每个 App 必须有唯一 ID
//   - 每个 App 必须有至少一个 Domain 或 Path
//   - 每个 App 必须有 Backend
//   - 不同 App 的 Backend 不能交叉
//   - 不同 App 的 Domain 不能重复
func NewRouter(cfg *UpstreamConfig) (*Router, error) {
	if cfg == nil || len(cfg.Apps) == 0 {
		return &Router{}, nil
	}
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	return &Router{apps: cfg.Apps}, nil
}

// ValidateConfig 校验 UpstreamConfig 的合法性
func ValidateConfig(cfg *UpstreamConfig) error {
	if cfg == nil {
		return nil
	}

	seenIDs := make(map[string]bool)
	seenBackends := make(map[string]string) // backend -> appID
	seenDomains := make(map[string]string)  // domain -> appID

	for _, app := range cfg.Apps {
		// 校验 ID 唯一
		if app.ID == "" {
			return fmt.Errorf("upstream: app ID is empty")
		}
		if seenIDs[app.ID] {
			return fmt.Errorf("upstream: duplicate app ID %q", app.ID)
		}
		seenIDs[app.ID] = true

		// 校验 Backend 非空
		if app.Backend == "" {
			return fmt.Errorf("upstream: app %q has no backend", app.ID)
		}

		// 校验路由规则非空
		if len(app.Domains) == 0 && len(app.Paths) == 0 {
			return fmt.Errorf("upstream: app %q has no domains or paths", app.ID)
		}

		// 校验 Backend 不与其他 App 交叉
		if existing, ok := seenBackends[app.Backend]; ok {
			return fmt.Errorf("upstream: backend %q of app %q conflicts with app %q",
				app.Backend, app.ID, existing)
		}
		seenBackends[app.Backend] = app.ID

		// 校验 Domain 不重复
		for _, domain := range app.Domains {
			domain = strings.ToLower(domain)
			if existing, ok := seenDomains[domain]; ok {
				return fmt.Errorf("upstream: domain %q of app %q conflicts with app %q",
					domain, app.ID, existing)
			}
			seenDomains[domain] = app.ID
		}
	}

	return nil
}

// Resolve 根据 Host 和 Path 解析目标 App
// 优先级：域名精确匹配 > 路径前缀匹配
func (r *Router) Resolve(host, path string) (*AppConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if len(r.apps) == 0 {
		return nil, fmt.Errorf("no upstream configured")
	}

	// 域名精确匹配
	hostLower := strings.ToLower(host)
	for i := range r.apps {
		for _, domain := range r.apps[i].Domains {
			if strings.ToLower(domain) == hostLower {
				return &r.apps[i], nil
			}
		}
	}

	// 路径前缀匹配
	for i := range r.apps {
		for _, p := range r.apps[i].Paths {
			if matchPath(path, p) {
				return &r.apps[i], nil
			}
		}
	}

	return nil, fmt.Errorf("no upstream for host=%s path=%s", host, path)
}

// ResolveByTarget 根据原始 Target 地址解析（非 HTTP 协议用）
func (r *Router) ResolveByTarget(target string) (*AppConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for i := range r.apps {
		if r.apps[i].Backend == target {
			return &r.apps[i], nil
		}
	}

	return nil, fmt.Errorf("no upstream for target=%s", target)
}

// Apps 返回当前所有 App 配置的快照（只读）
func (r *Router) Apps() []AppConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]AppConfig, len(r.apps))
	copy(result, r.apps)
	return result
}

// matchPath 路径前缀匹配
// pattern: "/api/a/*"  path: "/api/a/vms" → true
// pattern: "/api/a/*"  path: "/api/b/vms" → false
// pattern: "/api/a"    path: "/api/a"    → true (精确匹配)
func matchPath(path, pattern string) bool {
	if !strings.HasSuffix(pattern, "/*") {
		return path == pattern
	}
	prefix := strings.TrimSuffix(pattern, "*")
	return strings.HasPrefix(path, prefix)
}

// Reload 热加载路由配置（校验通过后才生效）
func (r *Router) Reload(cfg *UpstreamConfig) error {
	if cfg == nil {
		return fmt.Errorf("upstream: nil config")
	}
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.apps = cfg.Apps
	return nil
}
