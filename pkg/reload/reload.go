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
	mu       sync.RWMutex
	modules  map[string]*moduleEntry
	version  atomic.Int64
	lastLoad int64 // UnixMilli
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

	results := make([]ReloadResult, 0, len(configs))
	allOK := true

	for _, mc := range configs {
		result := g.reloadSingle(mc.Name, mc.Cfg)
		results = append(results, result)
		if !result.Success {
			allOK = false
		}
	}

	newVersion := g.version.Add(1)
	g.lastLoad = time.Now().UnixMilli()

	return &ReloadReport{
		Version:   newVersion,
		Timestamp: g.lastLoad,
		Results:   results,
		AllOK:     allOK,
		Took:      time.Since(start).String(),
	}
}

// ReloadAll 从配置文件全量重载所有注册模块
// 这是主要的热加载入口
func (g *GlobalReloader) ReloadAll() (*ReloadReport, error) {
	start := time.Now()

	results := make([]ReloadResult, 0, len(g.modules))
	allOK := true

	g.mu.RLock()
	defer g.mu.RUnlock()

	for name, entry := range g.modules {
		t0 := time.Now()
		err := entry.fn(nil) // nil 表示从默认源重载
		results = append(results, ReloadResult{
			Module:  name,
			Success: err == nil,
			Error:   errStr(err),
			Took:    time.Since(t0).String(),
		})
		if err != nil {
			allOK = false
		}
	}

	newVersion := g.version.Add(1)
	g.lastLoad = time.Now().UnixMilli()

	return &ReloadReport{
		Version:   newVersion,
		Timestamp: g.lastLoad,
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
	return g.lastLoad
}

// CfgPath 返回配置文件路径
func (g *GlobalReloader) CfgPath() string {
	return g.cfgPath
}

// reloadSingle 执行单模块重载
func (g *GlobalReloader) reloadSingle(name string, cfg interface{}) ReloadResult {
	t0 := time.Now()

	g.mu.RLock()
	entry, ok := g.modules[name]
	g.mu.RUnlock()

	if !ok {
		return ReloadResult{
			Module:  name,
			Success: false,
			Error:   fmt.Sprintf("module %q not registered", name),
			Took:    time.Since(t0).String(),
		}
	}

	err := entry.fn(cfg)
	return ReloadResult{
		Module:  name,
		Success: err == nil,
		Error:   errStr(err),
		Took:    time.Since(t0).String(),
	}
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
