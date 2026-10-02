package upstream

import (
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================
// PoolManager：按 App/集群 隔离的连接池管理器
// ============================================================

type AppPoolConfig struct {
	AppID       string `yaml:"app_id"`
	LocalAddr   string `yaml:"local_addr"`
	MaxPerHost  int    `yaml:"max_per_host"`
	MinIdle     int    `yaml:"min_idle"` // 每个 host 最少保持的空闲连接数（预热）
	MaxLifetime string `yaml:"max_lifetime"`
	MaxIdle     string `yaml:"max_idle"`
	CleanupMode string `yaml:"cleanup_mode"` // aggressive / conservative
}

type PoolManagerConfig struct {
	Apps []AppPoolConfig `yaml:"apps"`
}

type ClusterPool struct {
	pool      *Pool
	selector  *RoundRobinSelector
	localAddr string
}

type PoolManager struct {
	mu             sync.RWMutex
	clusters       map[string]*ClusterPool
	defaultCluster *ClusterPool
}

type PoolStats struct {
	TotalConns int32
	HostCount  int
	LocalAddr  string
	Backends   []string
}

func NewPoolManager(mgrCfg *PoolManagerConfig, upstreamCfg *UpstreamConfig) *PoolManager {
	pm := &PoolManager{
		clusters:       make(map[string]*ClusterPool),
		defaultCluster: newClusterPool(nil, nil),
	}

	if upstreamCfg == nil {
		return pm
	}

	appPoolOverrides := make(map[string]*AppPoolConfig)
	if mgrCfg != nil {
		for i := range mgrCfg.Apps {
			appPoolOverrides[mgrCfg.Apps[i].AppID] = &mgrCfg.Apps[i]
		}
	}

	for _, app := range upstreamCfg.Apps {
		apc := mergePoolConfig(app, appPoolOverrides[app.ID])
		cp := newClusterPool(apc, app.Backends)
		pm.clusters[app.ID] = cp

		// 预热：为每个 backend 预建 minIdle 个连接
		if apc.MinIdle > 0 {
			for _, backend := range app.Backends {
				if err := cp.pool.Warmup(backend); err != nil {
					log.Printf("[pool_manager] warmup %s/%s: %v", app.ID, backend, err)
				}
			}
		}
	}

	return pm
}

func mergePoolConfig(app AppConfig, override *AppPoolConfig) *AppPoolConfig {
	var base AppPoolConfig
	if app.Pool != nil {
		base = *app.Pool
	}
	base.AppID = app.ID

	if override != nil {
		if override.LocalAddr != "" {
			base.LocalAddr = override.LocalAddr
		}
		if override.MaxPerHost > 0 {
			base.MaxPerHost = override.MaxPerHost
		}
		if override.MinIdle > 0 {
			base.MinIdle = override.MinIdle
		}
		if override.MaxLifetime != "" {
			base.MaxLifetime = override.MaxLifetime
		}
		if override.MaxIdle != "" {
			base.MaxIdle = override.MaxIdle
		}
		if override.CleanupMode != "" {
			base.CleanupMode = override.CleanupMode
		}
	}

	return &base
}

func (pm *PoolManager) Get(appID string) (conn net.Conn, backend string, err error) {
	pm.mu.RLock()
	cp, ok := pm.clusters[appID]
	pm.mu.RUnlock()

	if !ok {
		cp = pm.defaultCluster
	}

	backend = cp.selector.Next()
	if backend == "" {
		return nil, "", fmt.Errorf("no backend for app %q", appID)
	}

	conn, err = cp.pool.Get(backend)
	return
}

func (pm *PoolManager) Put(appID, backend string, conn net.Conn) {
	pm.mu.RLock()
	cp, ok := pm.clusters[appID]
	pm.mu.RUnlock()

	if !ok {
		cp = pm.defaultCluster
	}
	cp.pool.Put(backend, conn)
}

// DialDedicated opens a non-pooled connection for a stateful Stream session.
// The target must belong to the resolved App; callers cannot use this method
// as an unrestricted TCP dialer. Local source binding follows the same App
// pool configuration used by request/response traffic.
func (pm *PoolManager) DialDedicated(appID, target string, timeout time.Duration) (net.Conn, error) {
	pm.mu.RLock()
	cp, ok := pm.clusters[appID]
	pm.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no pool for app %q", appID)
	}
	allowed := false
	for _, backend := range cp.selector.Backends() {
		if backend == target {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("target %q is not a backend of app %q", target, appID)
	}
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	if cp.localAddr != "" {
		local, err := net.ResolveTCPAddr("tcp", cp.localAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve local address %q: %w", cp.localAddr, err)
		}
		dialer.LocalAddr = local
	}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, fmt.Errorf("dial %s/%s: %w", appID, target, err)
	}
	return conn, nil
}

func (pm *PoolManager) Close() {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for _, cp := range pm.clusters {
		cp.pool.Close()
	}
	if pm.defaultCluster != nil {
		pm.defaultCluster.pool.Close()
	}
}

func (pm *PoolManager) Stats() map[string]PoolStats {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	result := make(map[string]PoolStats, len(pm.clusters)+1)
	for id, cp := range pm.clusters {
		total, hosts := cp.pool.Stats()
		result[id] = PoolStats{
			TotalConns: total,
			HostCount:  hosts,
			LocalAddr:  cp.localAddr,
			Backends:   cp.selector.Backends(),
		}
	}
	if pm.defaultCluster != nil {
		total, hosts := pm.defaultCluster.pool.Stats()
		result["_default"] = PoolStats{TotalConns: total, HostCount: hosts}
	}
	return result
}

// ============================================================
// Reload 热重载：关闭旧池，按新配置重建
// ============================================================

func (pm *PoolManager) Reload(mgrCfg *PoolManagerConfig, upstreamCfg *UpstreamConfig) error {
	if upstreamCfg == nil {
		return fmt.Errorf("upstream config is nil")
	}

	newPM := NewPoolManager(mgrCfg, upstreamCfg)

	// 原子替换 + 关闭旧池
	pm.mu.Lock()
	old := pm.clusters
	pm.clusters = newPM.clusters
	pm.defaultCluster = newPM.defaultCluster
	pm.mu.Unlock()

	for _, cp := range old {
		cp.pool.Close()
	}
	log.Printf("[pool_manager] reloaded: %d clusters", len(newPM.clusters))
	return nil
}

// ============================================================
// ClusterPool 构造
// ============================================================

func newClusterPool(apc *AppPoolConfig, backends []string) *ClusterPool {
	p := NewPool(nil)

	var localAddr string
	if apc != nil {
		localAddr = apc.LocalAddr
		if apc.MaxPerHost > 0 {
			p.maxPerHost = apc.MaxPerHost
		}
		if apc.MinIdle > 0 {
			p.minIdle = apc.MinIdle
		}
		if d := parseDuration(apc.MaxLifetime); d > 0 {
			p.maxLifetime = d
		}
		if d := parseDuration(apc.MaxIdle); d > 0 {
			p.maxIdle = d
		}
		if localAddr != "" {
			p.dialFunc = newBoundDialer(localAddr)
		}
	}

	return &ClusterPool{
		pool:      p,
		selector:  NewRoundRobinSelector(backends),
		localAddr: localAddr,
	}
}

func parseDuration(s string) time.Duration {
	if s == "" {
		return 0
	}
	d, _ := time.ParseDuration(s)
	return d
}

// ============================================================
// RoundRobinSelector
// ============================================================

type RoundRobinSelector struct {
	backends []string
	current  uint64
}

func NewRoundRobinSelector(backends []string) *RoundRobinSelector {
	return &RoundRobinSelector{backends: backends}
}

func (s *RoundRobinSelector) Next() string {
	if len(s.backends) == 0 {
		return ""
	}
	idx := atomic.AddUint64(&s.current, 1) - 1
	return s.backends[idx%uint64(len(s.backends))]
}

func (s *RoundRobinSelector) Backends() []string {
	result := make([]string, len(s.backends))
	copy(result, s.backends)
	return result
}

// ============================================================
// 绑定网卡的 dialer 工厂
// ============================================================

func newBoundDialer(localAddr string) func(addr string) (net.Conn, error) {
	laddr, err := net.ResolveTCPAddr("tcp", localAddr)
	if err != nil {
		return func(addr string) (net.Conn, error) {
			return nil, fmt.Errorf("invalid local_addr %q: %w", localAddr, err)
		}
	}

	return func(addr string) (net.Conn, error) {
		dialer := &net.Dialer{
			LocalAddr: laddr,
			Timeout:   5 * time.Second,
		}
		return dialer.Dial("tcp", addr)
	}
}
