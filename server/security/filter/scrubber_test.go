package filter

import "testing"

// ============================================================
// NewScrubber
// ============================================================

func TestNewScrubber_Nil(t *testing.T) {
	s := NewScrubber(nil)
	if s == nil {
		t.Fatal("should not be nil")
	}
	if len(s.Apps()) != 0 {
		t.Errorf("apps count = %d, want 0", len(s.Apps()))
	}
}

func TestNewScrubber_WithConfig(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-Debug"}},
			{App: "app-b", StripCookies: []string{"session"}},
		},
	})
	if len(s.Apps()) != 2 {
		t.Errorf("apps count = %d, want 2", len(s.Apps()))
	}
}

// ============================================================
// ScrubRequest — 请求过滤
// ============================================================

func TestScrubRequest_StripHeaders(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-App-A-Internal", "X-App-A-Debug"}},
		},
	})

	headers := map[string]string{
		"X-App-A-Internal": "secret",
		"X-App-A-Debug":    "true",
		"Content-Type":     "application/json",
		"Authorization":    "Bearer token",
	}
	result := s.ScrubRequest(headers, "app-a")

	if _, ok := result["X-App-A-Internal"]; ok {
		t.Error("X-App-A-Internal should be stripped")
	}
	if _, ok := result["X-App-A-Debug"]; ok {
		t.Error("X-App-A-Debug should be stripped")
	}
	if result["Content-Type"] != "application/json" {
		t.Error("Content-Type should be preserved")
	}
	if result["Authorization"] != "Bearer token" {
		t.Error("Authorization should be preserved")
	}
}

func TestScrubRequest_StripCookies(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripCookies: []string{"app_a_session", "app_a_debug"}},
		},
	})

	headers := map[string]string{
		"Cookie": "session=abc; app_a_session=secret; app_a_debug=1; token=xyz",
	}
	result := s.ScrubRequest(headers, "app-a")

	cookie := result["Cookie"]
	if cookie == "" {
		t.Fatal("Cookie header should not be empty")
	}
	if containsStr(cookie, "app_a_session") {
		t.Error("app_a_session should be stripped")
	}
	if containsStr(cookie, "app_a_debug") {
		t.Error("app_a_debug should be stripped")
	}
	if !containsStr(cookie, "session=abc") {
		t.Error("session should be preserved")
	}
	if !containsStr(cookie, "token=xyz") {
		t.Error("token should be preserved")
	}
}

func TestScrubRequest_AllCookiesStripped(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripCookies: []string{"a", "b"}},
		},
	})

	headers := map[string]string{
		"Cookie": "a=1; b=2",
	}
	result := s.ScrubRequest(headers, "app-a")

	if _, ok := result["Cookie"]; ok {
		t.Error("Cookie header should be removed when all cookies stripped")
	}
}

func TestScrubRequest_UnknownApp_Passthrough(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-Debug"}},
		},
	})

	headers := map[string]string{"X-Debug": "yes", "A": "1"}
	result := s.ScrubRequest(headers, "unknown-app")

	// 未知 app 不做过滤，原样返回
	if result["X-Debug"] != "yes" {
		t.Error("unknown app should passthrough")
	}
}

func TestScrubRequest_DoesNotMutateOriginal(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-Debug"}},
		},
	})

	original := map[string]string{"X-Debug": "yes", "A": "1"}
	s.ScrubRequest(original, "app-a")

	if _, ok := original["X-Debug"]; !ok {
		t.Error("original map should not be mutated")
	}
}

func TestScrubRequest_CaseInsensitiveHeader(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"x-debug"}},
		},
	})

	headers := map[string]string{"X-Debug": "yes"}
	result := s.ScrubRequest(headers, "app-a")

	if _, ok := result["X-Debug"]; ok {
		t.Error("case insensitive header strip should work")
	}
}

func TestScrubRequest_CaseInsensitiveCookie(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripCookies: []string{"Session"}},
		},
	})

	headers := map[string]string{
		"Cookie": "session=abc; token=xyz",
	}
	result := s.ScrubRequest(headers, "app-a")

	cookie := result["Cookie"]
	if containsStr(cookie, "session=abc") {
		t.Error("case insensitive cookie strip should work")
	}
}

// ============================================================
// ScrubResponse — 响应过滤 + Set-Cookie 改写
// ============================================================

func TestScrubResponse_StripHeaders(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-Internal"}},
		},
	})

	headers := map[string]string{
		"X-Internal": "secret",
		"Content-Type": "text/html",
	}
	result := s.ScrubResponse(headers, "app-a")

	if _, ok := result["X-Internal"]; ok {
		t.Error("X-Internal should be stripped")
	}
	if result["Content-Type"] != "text/html" {
		t.Error("Content-Type should be preserved")
	}
}

func TestScrubResponse_RewriteSetCookieDomain(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", CookieDomain: ".app-a.xxx.com"},
		},
	})

	headers := map[string]string{
		"Set-Cookie": "session=abc; Path=/; Domain=.old.com",
	}
	result := s.ScrubResponse(headers, "app-a")

	sc := result["Set-Cookie"]
	if !containsStr(sc, "Domain=.app-a.xxx.com") {
		t.Errorf("Set-Cookie should have new domain, got: %q", sc)
	}
	if containsStr(sc, "Domain=.old.com") {
		t.Error("old domain should be replaced")
	}
}

func TestScrubResponse_AddSetCookieDomain(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", CookieDomain: ".app-a.xxx.com"},
		},
	})

	// Set-Cookie 没有 Domain 属性
	headers := map[string]string{
		"Set-Cookie": "session=abc; Path=/; HttpOnly",
	}
	result := s.ScrubResponse(headers, "app-a")

	sc := result["Set-Cookie"]
	if !containsStr(sc, "Domain=.app-a.xxx.com") {
		t.Errorf("Set-Cookie should have domain added, got: %q", sc)
	}
}

func TestScrubResponse_NoCookieDomain_NoRewrite(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a"}, // 没配 cookie_domain
		},
	})

	original := "session=abc; Path=/; Domain=.old.com"
	headers := map[string]string{
		"Set-Cookie": original,
	}
	result := s.ScrubResponse(headers, "app-a")

	if result["Set-Cookie"] != original {
		t.Error("no cookie_domain config should not rewrite")
	}
}

func TestScrubResponse_UnknownApp_Passthrough(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-Internal"}},
		},
	})

	headers := map[string]string{"X-Internal": "secret"}
	result := s.ScrubResponse(headers, "unknown")

	if result["X-Internal"] != "secret" {
		t.Error("unknown app should passthrough")
	}
}

// ============================================================
// CookieDomain
// ============================================================

func TestCookieDomain(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a", CookieDomain: ".app-a.xxx.com"},
		},
	})

	if s.CookieDomain("app-a") != ".app-a.xxx.com" {
		t.Error("should return cookie domain")
	}
	if s.CookieDomain("unknown") != "" {
		t.Error("unknown app should return empty")
	}
}

// ============================================================
// Reload
// ============================================================

func TestReload_Valid(t *testing.T) {
	s := NewScrubber(nil)

	newCfg := &FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-x", StripHeaders: []string{"X-New"}},
		},
	}
	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if len(s.Apps()) != 1 {
		t.Errorf("apps count = %d, want 1", len(s.Apps()))
	}
}

func TestReload_Nil(t *testing.T) {
	s := NewScrubber(nil)
	if err := s.Reload(nil); err == nil {
		t.Error("nil reload should fail")
	}
}

func TestReload_InvalidConfig(t *testing.T) {
	s := NewScrubber(nil)
	if err := s.Reload(&FilterConfig{
		Apps: []AppFilterConfig{{App: ""}},
	}); err == nil {
		t.Error("empty app should fail")
	}
}

func TestReload_PreservesOld(t *testing.T) {
	s := NewScrubber(&FilterConfig{
		Apps: []AppFilterConfig{{App: "app-a"}},
	})

	s.Reload(&FilterConfig{
		Apps: []AppFilterConfig{{App: ""}},
	})

	if len(s.Apps()) != 1 {
		t.Error("invalid reload should preserve old config")
	}
}

// ============================================================
// ValidateFilterConfig
// ============================================================

func TestValidateFilterConfig_Valid(t *testing.T) {
	cfg := &FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a"},
			{App: "app-b"},
		},
	}
	if err := ValidateFilterConfig(cfg); err != nil {
		t.Errorf("valid config: %v", err)
	}
}

func TestValidateFilterConfig_EmptyApp(t *testing.T) {
	if err := ValidateFilterConfig(&FilterConfig{
		Apps: []AppFilterConfig{{App: ""}},
	}); err == nil {
		t.Error("empty app should fail")
	}
}

func TestValidateFilterConfig_DuplicateApp(t *testing.T) {
	if err := ValidateFilterConfig(&FilterConfig{
		Apps: []AppFilterConfig{
			{App: "app-a"},
			{App: "app-a"},
		},
	}); err == nil {
		t.Error("duplicate app should fail")
	}
}

func TestValidateFilterConfig_Nil(t *testing.T) {
	if err := ValidateFilterConfig(nil); err != nil {
		t.Errorf("nil config: %v", err)
	}
}

// ============================================================
// rewriteCookieDomain 单元测试
// ============================================================

func TestRewriteCookieDomain_Replace(t *testing.T) {
	input := "session=abc; Path=/; Domain=.old.com; HttpOnly"
	got := rewriteCookieDomain(input, ".new.com")
	if !containsStr(got, "Domain=.new.com") {
		t.Errorf("should replace domain, got: %q", got)
	}
	if containsStr(got, "Domain=.old.com") {
		t.Error("old domain should be gone")
	}
}

func TestRewriteCookieDomain_Add(t *testing.T) {
	input := "session=abc; Path=/"
	got := rewriteCookieDomain(input, ".new.com")
	if !containsStr(got, "Domain=.new.com") {
		t.Errorf("should add domain, got: %q", got)
	}
}

func TestRewriteCookieDomain_CaseInsensitive(t *testing.T) {
	input := "session=abc; domain=.old.com"
	got := rewriteCookieDomain(input, ".new.com")
	if containsStr(got, "domain=.old.com") {
		t.Error("case insensitive replace should work")
	}
}

// ============================================================
// 辅助
// ============================================================

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && findSubstr(s, sub)
}

func findSubstr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
