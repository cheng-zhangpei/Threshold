package authz

import (
	"fmt"
	"sync"
)

// ============================================================
// 2.2 跨应用白名单
// ============================================================

type CrossAppRule struct {
	From     string   `yaml:"from"`
	To       string   `yaml:"to"`
	Paths    []string `yaml:"paths"`
	Method   string   `yaml:"method"`
	TokenTTL string   `yaml:"token_ttl"`
}

type AuthzConfig struct {
	DefaultPolicy string         `yaml:"default_policy"` // "deny" 或 "allow"
	Whitelist     []CrossAppRule `yaml:"whitelist"`
	TokenSecret   string         `yaml:"token_secret"` // HMAC-SHA256 密钥
}

type Whitelist struct {
	mu     sync.RWMutex
	rules  []CrossAppRule
	policy string
}

// NewWhitelist 创建白名单实例
// default_policy 默认为 "deny"（最安全）
func NewWhitelist(cfg *AuthzConfig) *Whitelist {
	w := &Whitelist{policy: "deny"}
	if cfg != nil {
		if cfg.DefaultPolicy != "" {
			w.policy = cfg.DefaultPolicy
		}
		w.rules = cfg.Whitelist
	}
	return w
}

// Check 检查跨应用调用是否在白名单中
// 返回 (allowed, tokenTTL)
func (w *Whitelist) Check(from, to, path, method string) (bool, string) {
	w.mu.RLock()
	defer w.mu.RUnlock()

	for _, rule := range w.rules {
		if rule.From != from || rule.To != to {
			continue
		}
		if rule.Method != "" && rule.Method != method {
			continue
		}
		for _, p := range rule.Paths {
			if matchPath(path, p) {
				return true, rule.TokenTTL
			}
		}
	}

	if w.policy == "allow" {
		return true, ""
	}
	return false, ""
}

// Rules 返回当前规则快照
func (w *Whitelist) Rules() []CrossAppRule {
	w.mu.RLock()
	defer w.mu.RUnlock()
	result := make([]CrossAppRule, len(w.rules))
	copy(result, w.rules)
	return result
}

// Policy 返回当前默认策略
func (w *Whitelist) Policy() string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.policy
}

// Reload 热加载白名单（校验通过后生效）
func (w *Whitelist) Reload(cfg *AuthzConfig) error {
	if cfg == nil {
		return fmt.Errorf("authz: nil config")
	}
	if err := ValidateAuthzConfig(cfg); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.policy = cfg.DefaultPolicy
	w.rules = cfg.Whitelist
	return nil
}

// ValidateAuthzConfig 校验白名单配置
func ValidateAuthzConfig(cfg *AuthzConfig) error {
	if cfg == nil {
		return nil
	}
	if cfg.DefaultPolicy != "" && cfg.DefaultPolicy != "deny" && cfg.DefaultPolicy != "allow" {
		return fmt.Errorf("authz: invalid default_policy %q (must be deny or allow)", cfg.DefaultPolicy)
	}
	for i, rule := range cfg.Whitelist {
		if rule.From == "" {
			return fmt.Errorf("authz: rule[%d] from is empty", i)
		}
		if rule.To == "" {
			return fmt.Errorf("authz: rule[%d] to is empty", i)
		}
		if len(rule.Paths) == 0 {
			return fmt.Errorf("authz: rule[%d] paths is empty", i)
		}
	}
	return nil
}

// matchPath 路径匹配
func matchPath(path, pattern string) bool {
	if pattern == "*" {
		return true
	}
	if pattern == path {
		return true
	}
	if len(pattern) >= 2 && pattern[len(pattern)-2:] == "/*" {
		prefix := pattern[:len(pattern)-1]
		return len(path) >= len(prefix) && path[:len(prefix)] == prefix
	}
	return false
}
