package upstream

import (
	"testing"
)

// ============================================================
// ValidateConfig 测试
// ============================================================

func TestValidateConfig_Nil(t *testing.T) {
	if err := ValidateConfig(nil); err != nil {
		t.Errorf("nil config should pass, got: %v", err)
	}
}

func TestValidateConfig_Valid(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Paths: []string{"/api/a/*"}, Backend: "10.0.1.10:8080"},
			{ID: "app-b", Domains: []string{"b.example.com"}, Paths: []string{"/api/b/*"}, Backend: "10.0.2.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Errorf("valid config should pass, got: %v", err)
	}
}

func TestValidateConfig_EmptyID(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("empty ID should fail")
	}
}

func TestValidateConfig_DuplicateID(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a1.example.com"}, Backend: "10.0.1.10:8080"},
			{ID: "app-a", Domains: []string{"a2.example.com"}, Backend: "10.0.2.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("duplicate ID should fail")
	}
}

func TestValidateConfig_BackendOverlap(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backend: "10.0.1.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("backend overlap should fail")
	}
}

func TestValidateConfig_DomainOverlap(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"shared.example.com"}, Backend: "10.0.1.10:8080"},
			{ID: "app-b", Domains: []string{"shared.example.com"}, Backend: "10.0.2.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("domain overlap should fail")
	}
}

func TestValidateConfig_DomainCaseInsensitive(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"App.Example.COM"}, Backend: "10.0.1.10:8080"},
			{ID: "app-b", Domains: []string{"app.example.com"}, Backend: "10.0.2.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("domain overlap (case insensitive) should fail")
	}
}

func TestValidateConfig_NoBackend(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("no backend should fail")
	}
}

func TestValidateConfig_NoRoutes(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Backend: "10.0.1.10:8080"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("no domains or paths should fail")
	}
}

// ============================================================
// NewRouter 测试
// ============================================================

func TestNewRouter_NilConfig(t *testing.T) {
	r, err := NewRouter(nil)
	if err != nil {
		t.Fatalf("nil config should not error, got: %v", err)
	}
	if r == nil {
		t.Fatal("router should not be nil")
	}
	if len(r.Apps()) != 0 {
		t.Errorf("expected 0 apps, got %d", len(r.Apps()))
	}
}

func TestNewRouter_InvalidConfig(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
			{ID: "app-a", Domains: []string{"b.example.com"}, Backend: "10.0.2.10:8080"},
		},
	}
	r, err := NewRouter(cfg)
	if err == nil {
		t.Error("invalid config should return error")
	}
	if r != nil {
		t.Error("router should be nil on error")
	}
}

func TestNewRouter_ValidConfig(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("valid config should not error, got: %v", err)
	}
	if len(r.Apps()) != 1 {
		t.Errorf("expected 1 app, got %d", len(r.Apps()))
	}
}

// ============================================================
// Resolve 测试
// ============================================================

func testRouter(t *testing.T) *Router {
	t.Helper()
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"app-a.example.com"}, Paths: []string{"/api/a/*"}, Backend: "10.0.1.10:8080"},
			{ID: "app-b", Domains: []string{"app-b.example.com"}, Paths: []string{"/api/b/*"}, Backend: "10.0.2.10:8080"},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return r
}

func TestResolve_DomainMatch(t *testing.T) {
	r := testRouter(t)
	app, err := r.Resolve("app-a.example.com", "/")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("expected app-a, got %s", app.ID)
	}
}

func TestResolve_DomainMatch_CaseInsensitive(t *testing.T) {
	r := testRouter(t)
	app, err := r.Resolve("APP-A.EXAMPLE.COM", "/")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("expected app-a, got %s", app.ID)
	}
}

func TestResolve_PathMatch(t *testing.T) {
	r := testRouter(t)
	app, err := r.Resolve("unknown.example.com", "/api/a/vms")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("expected app-a, got %s", app.ID)
	}
}

func TestResolve_PathMatch_NoCrossLeak(t *testing.T) {
	r := testRouter(t)
	app, err := r.Resolve("unknown.example.com", "/api/b/vms")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if app.ID != "app-b" {
		t.Errorf("expected app-b, got %s", app.ID)
	}
}

func TestResolve_DomainPriorityOverPath(t *testing.T) {
	// app-a 的 domain 是 a.example.com，path 是 /api/a/*
	// app-b 的 path 是 /api/b/*
	// 用 a.example.com + /api/b/xxx → 应该匹配 app-a（domain 优先）
	r := testRouter(t)
	app, err := r.Resolve("app-a.example.com", "/api/b/xxx")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("domain should take priority: expected app-a, got %s", app.ID)
	}
}

func TestResolve_NoMatch(t *testing.T) {
	r := testRouter(t)
	_, err := r.Resolve("unknown.example.com", "/unknown")
	if err == nil {
		t.Error("no match should return error")
	}
}

func TestResolve_EmptyRouter(t *testing.T) {
	r, _ := NewRouter(nil)
	_, err := r.Resolve("anything.com", "/")
	if err == nil {
		t.Error("empty router should return error")
	}
}

// ============================================================
// ResolveByTarget 测试
// ============================================================

func TestResolveByTarget_Match(t *testing.T) {
	r := testRouter(t)
	app, err := r.ResolveByTarget("10.0.1.10:8080")
	if err != nil {
		t.Fatalf("ResolveByTarget: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("expected app-a, got %s", app.ID)
	}
}

func TestResolveByTarget_NoMatch(t *testing.T) {
	r := testRouter(t)
	_, err := r.ResolveByTarget("10.0.99.99:8080")
	if err == nil {
		t.Error("no match should return error")
	}
}

// ============================================================
// Reload 测试
// ============================================================

func TestReload_Valid(t *testing.T) {
	r := testRouter(t)

	newCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-c", Domains: []string{"c.example.com"}, Backend: "10.0.3.10:8080"},
		},
	}
	if err := r.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	app, err := r.Resolve("c.example.com", "/")
	if err != nil {
		t.Fatalf("Resolve after reload: %v", err)
	}
	if app.ID != "app-c" {
		t.Errorf("expected app-c, got %s", app.ID)
	}

	// 旧的 app-a 应该不存在了
	_, err = r.Resolve("app-a.example.com", "/")
	if err == nil {
		t.Error("old app-a should not resolve after reload")
	}
}

func TestReload_Invalid(t *testing.T) {
	r := testRouter(t)

	badCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
			{ID: "app-a", Domains: []string{"b.example.com"}, Backend: "10.0.2.10:8080"},
		},
	}
	if err := r.Reload(badCfg); err == nil {
		t.Error("invalid reload should fail")
	}

	// 旧配置应该仍然生效
	app, err := r.Resolve("app-a.example.com", "/")
	if err != nil {
		t.Fatalf("old config should still work: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("expected app-a, got %s", app.ID)
	}
}

func TestReload_Nil(t *testing.T) {
	r := testRouter(t)
	if err := r.Reload(nil); err == nil {
		t.Error("nil reload should fail")
	}
}

// ============================================================
// matchPath 测试
// ============================================================

func TestMatchPath_PrefixWildcard(t *testing.T) {
	tests := []struct {
		path    string
		pattern string
		want    bool
	}{
		{"/api/a/vms", "/api/a/*", true},
		{"/api/a/", "/api/a/*", true},
		{"/api/b/vms", "/api/a/*", false},
		{"/api/a", "/api/a/*", false},
		{"/api/a/vms/extra", "/api/a/*", true},
	}
	for _, tt := range tests {
		got := matchPath(tt.path, tt.pattern)
		if got != tt.want {
			t.Errorf("matchPath(%q, %q) = %v, want %v", tt.path, tt.pattern, got, tt.want)
		}
	}
}

func TestMatchPath_Exact(t *testing.T) {
	tests := []struct {
		path    string
		pattern string
		want    bool
	}{
		{"/api/a", "/api/a", true},
		{"/api/a/", "/api/a", false},
		{"/api/b", "/api/a", false},
	}
	for _, tt := range tests {
		got := matchPath(tt.path, tt.pattern)
		if got != tt.want {
			t.Errorf("matchPath(%q, %q) = %v, want %v", tt.path, tt.pattern, got, tt.want)
		}
	}
}
