package filter

import (
	"fmt"
	"strings"
	"sync"
)

// ============================================================
// 3.1 字段过滤 + 3.2 会话隔离
// ============================================================

type AppFilterConfig struct {
	App          string   `yaml:"app"`
	StripHeaders []string `yaml:"strip_headers"`
	StripCookies []string `yaml:"strip_cookies"`
	CookieDomain string   `yaml:"cookie_domain"` // 3.2 会话隔离
}

type FilterConfig struct {
	Apps []AppFilterConfig `yaml:"apps"`
}

type Scrubber struct {
	mu   sync.RWMutex
	apps map[string]*AppFilterConfig // key = appID
}

func NewScrubber(cfg *FilterConfig) *Scrubber {
	s := &Scrubber{
		apps: make(map[string]*AppFilterConfig),
	}
	if cfg != nil {
		for i := range cfg.Apps {
			app := &cfg.Apps[i]
			s.apps[app.App] = app
		}
	}
	return s
}

// ScrubRequest 过滤请求 headers
// - 删除配置中的敏感 headers
// - 从 Cookie 中删除配置中的敏感 cookies
// 返回新的 headers（不修改原 map）
func (s *Scrubber) ScrubRequest(headers map[string]string, appID string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cfg := s.apps[appID]
	if cfg == nil {
		return headers
	}

	result := make(map[string]string, len(headers))
	for k, v := range headers {
		// 包含敏感字段直接跳过
		if contains(cfg.StripHeaders, k) {
			continue
		}
		// 只要有cookie一定要drop掉，缓存target的cookie域
		if strings.EqualFold(k, "Cookie") {
			v = stripCookies(v, cfg.StripCookies)
			if v == "" {
				continue
			}
		}
		result[k] = v
	}
	return result
}

// ScrubResponse 过滤响应 headers
// - 删除配置中的敏感 headers
// - 改写 Set-Cookie 的 Domain 为目标 App 的 cookie_domain（3.2 会话隔离）
func (s *Scrubber) ScrubResponse(headers map[string]string, appID string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cfg := s.apps[appID]
	if cfg == nil {
		return headers
	}

	result := make(map[string]string, len(headers))
	for k, v := range headers {
		if contains(cfg.StripHeaders, k) {
			continue
		}
		// 3.2 改写 Set-Cookie 的 Domain
		if strings.EqualFold(k, "Set-Cookie") && cfg.CookieDomain != "" {
			v = rewriteCookieDomain(v, cfg.CookieDomain)
		}
		result[k] = v
	}

	return result
}

// CookieDomain 返回目标 App 的 Cookie 域
func (s *Scrubber) CookieDomain(appID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cfg := s.apps[appID]
	if cfg == nil {
		return ""
	}
	return cfg.CookieDomain
}

// Apps 返回所有已配置的 appID 列表
func (s *Scrubber) Apps() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]string, 0, len(s.apps))
	for id := range s.apps {
		result = append(result, id)
	}
	return result
}

// Reload 热加载过滤规则（校验通过后生效）
func (s *Scrubber) Reload(cfg *FilterConfig) error {
	if cfg == nil {
		return fmt.Errorf("filter: nil config")
	}
	if err := ValidateFilterConfig(cfg); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps = make(map[string]*AppFilterConfig)
	for i := range cfg.Apps {
		app := &cfg.Apps[i]
		s.apps[app.App] = app
	}
	return nil
}

// ValidateFilterConfig 校验过滤配置
func ValidateFilterConfig(cfg *FilterConfig) error {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]bool)
	for i, app := range cfg.Apps {
		if app.App == "" {
			return fmt.Errorf("filter: apps[%d] app is empty", i)
		}
		if seen[app.App] {
			return fmt.Errorf("filter: duplicate app %q", app.App)
		}
		seen[app.App] = true
	}
	return nil
}

// ============================================================
// Cookie 辅助函数
// ============================================================

// stripCookies 从 Cookie 字符串中删除指定的 cookie
// "session=abc; app_a_debug=1; token=xyz" → 删除 app_a_debug → "session=abc; token=xyz"
func stripCookies(cookieStr string, stripNames []string) string {
	pairs := strings.Split(cookieStr, ";")
	var result []string
	for _, pair := range pairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name := pair
		if idx := strings.Index(pair, "="); idx >= 0 {
			name = strings.TrimSpace(pair[:idx])
		}
		if contains(stripNames, name) {
			continue
		}
		result = append(result, pair)
	}
	return strings.Join(result, "; ")
}

// rewriteCookieDomain 改写 Set-Cookie 值中的 Domain 属性
// 如果已有 Domain，替换它；如果没有，追加。
// 例如: "session=abc; Path=/; Domain=.old.com" → "session=abc; Path=/; Domain=.app-a.xxx.com"
func rewriteCookieDomain(setCookie string, newDomain string) string {
	parts := strings.Split(setCookie, ";")
	found := false
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(trimmed), "domain=") {
			parts[i] = " Domain=" + newDomain
			found = true
			break
		}
	}
	if !found {
		parts = append(parts, " Domain="+newDomain)
	}
	return strings.Join(parts, ";")
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if strings.EqualFold(s, item) {
			return true
		}
	}
	return false
}
