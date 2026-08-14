package identity

import (
	"strings"
	"sync"
)

// ============================================================
// 2.1 X-App-ID 注入 + 防伪造
// 策略：永远丢弃客户端的同名 Header，永远注入网关确定的值。
// 安全策略不可配置，防止误配导致绕过。
// ============================================================

type Config struct {
	Header string `yaml:"header"` // 注入的 Header 名（默认 "X-App-ID"）
}

type Injector struct {
	mu  sync.RWMutex
	cfg Config
}

func NewInjector(cfg *Config) *Injector {
	c := Config{Header: "X-App-ID"}
	if cfg != nil && cfg.Header != "" {
		c.Header = cfg.Header
	}
	return &Injector{cfg: c}
}

// Inject 注入 AppID 到 headers 中
// 策略：永远丢弃客户端传入的同名 Header，注入网关确定的 AppID。
// 返回新的 headers（不修改原 map）。
// 如果 appID 为空，仅做 strip 不注入。
func (in *Injector) Inject(headers map[string]string, appID string) map[string]string {
	in.mu.RLock()
	defer in.mu.RUnlock()

	result := make(map[string]string, len(headers)+1)

	for k, v := range headers {
		// 永远丢弃客户端的同名 Header，不允许配置关闭
		if strings.EqualFold(k, in.cfg.Header) {
			continue
		}
		result[k] = v
	}

	// 注入网关确定的 AppID（空值不注入）
	if appID != "" {
		result[in.cfg.Header] = appID
	}

	return result
}

// HeaderName 返回注入的 Header 名称
func (in *Injector) HeaderName() string {
	in.mu.RLock()
	defer in.mu.RUnlock()
	return in.cfg.Header
}

// Reload 热加载配置（仅允许修改 Header 名，安全策略不可变）
func (in *Injector) Reload(cfg *Config) {
	if cfg == nil {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if cfg.Header != "" {
		in.cfg.Header = cfg.Header
	}
}
