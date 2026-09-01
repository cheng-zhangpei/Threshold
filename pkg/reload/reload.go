package reload

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================
// Reloadable 接口
// ============================================================

// Reloadable 所有支持热加载的模块必须实现此接口
// Reload 执行原子性配置替换，失败时回滚到旧配置
// 返回 nil 表示成功，非 nil 表示失败（旧配置保持不变）
type Reloadable interface {
	Reload(cfg interface{}) error
	Name() string
}

// ============================================================
// ReloadResult 单模块重载结果
// ============================================================

type ReloadResult struct {
	Module  string `json:"module"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
	Took    string `json:"took"`
}

// ============================================================
// ReloadReport 全局重载报告
// ============================================================

type ReloadReport struct {
	Version   int64          `json:"version"`
	Timestamp int64          `json:"timestamp"` // UnixMilli
	Results   []ReloadResult `json:"results"`
	AllOK     bool           `json:"all_ok"`
	Took      string         `json:"took"`
}

// ============================================================
// ReloadFunc 模块重载函数
// ============================================================

// ReloadFunc 封装一个模块的重载逻辑
// cfg 是该模块的新配置，由调用者负责类型断言
type ReloadFunc func(cfg interface{}) error

// moduleEntry 注册的模块条目
type moduleEntry struct {
	name string
	fn   ReloadFunc
}

// ============================================================
// GlobalReloader 全局配置重载器
// ============================================================

// GlobalReloader 统一管理所有模块的热加载
// 支持：
//   - 按模块名选择性重载
//   - 全量重载（所有注册模块）
//   - 配置版本号跟踪（为分布式扩展预留）
//   - 原子性：单模块失败不影响其他模块
type GlobalReloader struct {
	// mu only protects the registry. A reload callback must never execute while
	// this lock is held: callbacks can be slow and may themselves register
	// auxiliary modules.
	mu          sync.RWMutex
	modules     map[string]*moduleEntry
	moduleOrder []string

	// reloadMu serializes reload transactions, but deliberately does not block
	// Register. Each transaction operates on a point-in-time registry snapshot.
	// This keeps full reload order deterministic and prevents two reloads from
	// interleaving side effects across dependent modules.
	reloadMu sync.Mutex
	version  atomic.Int64
	lastLoad atomic.Int64 // UnixMilli
	cfgPath  string
}

// NewGlobalReloader 创建全局重载器
func NewGlobalReloader(cfgPath string) *GlobalReloader {
	return &GlobalReloader{
		modules: make(map[string]*moduleEntry),
		cfgPath: cfgPath,
	}
}

// Register 注册一个可重载模块
func (g *GlobalReloader) Register(name string, fn ReloadFunc) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.modules[name]; !exists {
		g.moduleOrder = append(g.moduleOrder, name)
	}
	g.modules[name] = &moduleEntry{name: name, fn: fn}
}

// ReloadModule 重载单个模块
type ModuleConfig struct {
	Name string      // 模块名
	Cfg  interface{} // 该模块的新配置
}

// ReloadModules 按指定顺序重载多个模块
// 返回每个模块的重载结果
func (g *GlobalReloader) ReloadModules(configs []ModuleConfig) *ReloadReport {
	start := time.Now()
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	results := make([]ReloadResult, 0, len(configs))
	allOK := true

	for _, requested := range g.snapshotRequested(configs) {
		result := requested.result()
		results = append(results, result)
		if !result.Success {
			allOK = false
		}
	}

	newVersion := g.version.Add(1)
	timestamp := time.Now().UnixMilli()
	g.lastLoad.Store(timestamp)

	return &ReloadReport{
		Version:   newVersion,
		Timestamp: timestamp,
		Results:   results,
		AllOK:     allOK,
		Took:      time.Since(start).String(),
	}
}

// ReloadAll 从配置文件全量重载所有注册模块
// 这是主要的热加载入口
func (g *GlobalReloader) ReloadAll() (*ReloadReport, error) {
	start := time.Now()
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	entries := g.snapshotModules()
	results := make([]ReloadResult, 0, len(entries))
	allOK := true

	// Registration order is the explicit full-reload order. A module that is
	// re-registered keeps its original position. Modules with dependencies must
	// therefore be registered after the modules they depend on.
	for _, entry := range entries {
		result := callReload(entry.name, entry.fn, nil) // nil: default source
		results = append(results, result)
		if !result.Success {
			allOK = false
		}
	}

	newVersion := g.version.Add(1)
	timestamp := time.Now().UnixMilli()
	g.lastLoad.Store(timestamp)

	return &ReloadReport{
		Version:   newVersion,
		Timestamp: timestamp,
		Results:   results,
		AllOK:     allOK,
		Took:      time.Since(start).String(),
	}, nil
}

// Version 返回当前配置版本号
func (g *GlobalReloader) Version() int64 {
	return g.version.Load()
}

// LastReload 返回上次重载时间（UnixMilli），0 表示从未重载
func (g *GlobalReloader) LastReload() int64 {
	return g.lastLoad.Load()
}

// CfgPath 返回配置文件路径
func (g *GlobalReloader) CfgPath() string {
	return g.cfgPath
}

type requestedModule struct {
	name  string
	cfg   interface{}
	entry *moduleEntry
}

func (r requestedModule) result() ReloadResult {
	if r.entry == nil {
		return ReloadResult{
			Module:  r.name,
			Success: false,
			Error:   fmt.Sprintf("module %q not registered", r.name),
			Took:    "0s",
		}
	}
	return callReload(r.name, r.entry.fn, r.cfg)
}

// snapshotRequested resolves every requested module under one registry read
// lock. A ReloadModules transaction therefore uses one consistent registry
// view even if Register runs while an earlier callback is still executing.
func (g *GlobalReloader) snapshotRequested(configs []ModuleConfig) []requestedModule {
	g.mu.RLock()
	defer g.mu.RUnlock()

	requested := make([]requestedModule, 0, len(configs))
	for _, cfg := range configs {
		requested = append(requested, requestedModule{
			name:  cfg.Name,
			cfg:   cfg.Cfg,
			entry: g.modules[cfg.Name],
		})
	}
	return requested
}

// snapshotModules captures registered callbacks in their deterministic
// registration order. The snapshot lets callbacks run without holding mu, so
// a slow callback never delays Register or a point lookup by ReloadModules.
func (g *GlobalReloader) snapshotModules() []*moduleEntry {
	g.mu.RLock()
	defer g.mu.RUnlock()

	entries := make([]*moduleEntry, 0, len(g.moduleOrder))
	for _, name := range g.moduleOrder {
		if entry, ok := g.modules[name]; ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

// callReload contains a plugin/module panic at the process boundary. A panic
// is reported as a failed module reload, allowing the remaining independent
// modules to continue through the same reload transaction.
func callReload(name string, fn ReloadFunc, cfg interface{}) (result ReloadResult) {
	start := time.Now()
	result.Module = name
	defer func() {
		if recovered := recover(); recovered != nil {
			result.Success = false
			result.Error = fmt.Sprintf("reload panic: %v", recovered)
		}
		result.Took = time.Since(start).String()
	}()

	err := fn(cfg)
	result.Success = err == nil
	result.Error = errStr(err)
	return result
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
