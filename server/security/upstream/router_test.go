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
			{ID: "app-a", Domains: []string{"a.example.com"}, Paths: []string{"/api/a/*"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"b.example.com"}, Paths: []string{"/api/b/*"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Errorf("valid config should pass, got: %v", err)
	}
}

func TestValidateConfig_EmptyID(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("empty ID should fail")
	}
}

func TestValidateConfig_DuplicateID(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a1.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-a", Domains: []string{"a2.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("duplicate ID should fail")
	}
}

func TestValidateConfig_BackendOverlap(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("backend overlap should fail")
	}
}

func TestValidateConfig_DomainOverlap(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"shared.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"shared.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("domain overlap should fail")
	}
}

func TestValidateConfig_DomainCaseInsensitive(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"App.Example.COM"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"app.example.com"}, Backends: []string{"10.0.2.10:8080"}},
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
			{ID: "app-a", Backends: []string{"10.0.1.10:8080"}},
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
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-a", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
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
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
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
			{ID: "app-a", Domains: []string{"app-a.example.com"}, Paths: []string{"/api/a/*"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"app-b.example.com"}, Paths: []string{"/api/b/*"}, Backends: []string{"10.0.2.10:8080"}},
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
			{ID: "app-c", Domains: []string{"c.example.com"}, Backends: []string{"10.0.3.10:8080"}},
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
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-a", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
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

// ============================================================
// 通配符域名匹配测试
// ============================================================

func TestResolve_WildcardDomain(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"*.app-a.svc.cluster.local"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	tests := []struct {
		host string
		want bool
	}{
		{"pod-1.app-a.svc.cluster.local", true},
		{"pod-2.app-a.svc.cluster.local", true},
		{"app-a.svc.cluster.local", false},     // 没有子域
		{"x.y.app-a.svc.cluster.local", false}, // 多级子域
		{"app-b.svc.cluster.local", false},     // 不匹配
	}
	for _, tt := range tests {
		_, err := r.Resolve(tt.host, "/")
		got := err == nil
		if got != tt.want {
			t.Errorf("Resolve host=%q match=%v want=%v", tt.host, got, tt.want)
		}
	}
}

func TestResolve_MixedExactAndWildcard(t *testing.T) {
	// 精确匹配优先于通配符
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"exact.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"*.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// exact.example.com → app-a（精确匹配优先）
	app, err := r.Resolve("exact.example.com", "/")
	if err != nil || app.ID != "app-a" {
		t.Errorf("exact match: got %q, want app-a", app.ID)
	}

	// other.example.com → app-b（通配符匹配）
	app, err = r.Resolve("other.example.com", "/")
	if err != nil || app.ID != "app-b" {
		t.Errorf("wildcard match: got %q, want app-b", app.ID)
	}
}

func TestResolve_K8sScenario(t *testing.T) {
	// 模拟 K8s 场景：多个服务通过通配符绑定到同一个 app
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"*.app-a.default.svc.cluster.local"}, Backends: []string{"10.0.1.10:8080", "10.0.1.11:8080"}},
			{ID: "app-b", Domains: []string{"*.app-b.default.svc.cluster.local"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	app, err := r.Resolve("web-0.app-a.default.svc.cluster.local", "/api")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if app.ID != "app-a" {
		t.Errorf("got %q, want app-a", app.ID)
	}
	if len(app.Backends) != 2 {
		t.Errorf("backends count = %d, want 2", len(app.Backends))
	}
}

func TestResolve_MixedIPAndDomain(t *testing.T) {
	// 一个 app 有 IP backend，另一个有 domain backend
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "legacy", Domains: []string{"legacy.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "k8s-app", Domains: []string{"*.k8s.local"}, Backends: []string{"service.default.svc.cluster.local:8080"}},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// IP backend
	app, _ := r.Resolve("legacy.example.com", "/")
	if app.ID != "legacy" || app.Backends[0] != "10.0.1.10:8080" {
		t.Errorf("legacy: got %q / %q", app.ID, app.Backends[0])
	}

	// Domain backend
	app, _ = r.Resolve("api.k8s.local", "/")
	if app.ID != "k8s-app" || app.Backends[0] != "service.default.svc.cluster.local:8080" {
		t.Errorf("k8s: got %q / %q", app.ID, app.Backends[0])
	}
}

func TestResolve_MultipleBackends(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"},
				Backends: []string{"10.0.1.10:8080", "10.0.1.11:8080", "10.0.1.12:8080"}},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	app, _ := r.Resolve("a.example.com", "/")
	if len(app.Backends) != 3 {
		t.Errorf("backends count = %d, want 3", len(app.Backends))
	}
}

// ============================================================
// CIDR 子网匹配测试
// ============================================================

func TestResolveByTarget_CIDRMatch(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}, Subnet: "10.0.1.0/24"},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}, Subnet: "10.0.2.0/24"},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	tests := []struct {
		target string
		want   string
	}{
		{"10.0.1.10:8080", "app-a"}, // 精确匹配
		{"10.0.1.99:9999", "app-a"}, // CIDR 匹配
		{"10.0.2.10:8080", "app-b"},
		{"10.0.2.200:1234", "app-b"}, // CIDR 匹配
		{"10.0.3.1:8080", ""},        // 不匹配任何子网
	}
	for _, tt := range tests {
		app, err := r.ResolveByTarget(tt.target)
		if tt.want == "" {
			if err == nil {
				t.Errorf("ResolveByTarget(%q) should fail, got %q", tt.target, app.ID)
			}
			continue
		}
		if err != nil {
			t.Errorf("ResolveByTarget(%q): %v", tt.target, err)
			continue
		}
		if app.ID != tt.want {
			t.Errorf("ResolveByTarget(%q) = %q, want %q", tt.target, app.ID, tt.want)
		}
	}
}

func TestResolveByTarget_ExactBackendPriority(t *testing.T) {
	// 精确匹配优先于 CIDR
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}, Subnet: "10.0.1.0/24"},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.1.10:9090"}, Subnet: "10.0.1.0/24"},
		},
	}
	r, err := NewRouter(cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// 精确匹配 app-a 的 backend
	app, _ := r.ResolveByTarget("10.0.1.10:8080")
	if app.ID != "app-a" {
		t.Errorf("exact match: got %q, want app-a", app.ID)
	}

	// 精确匹配 app-b 的 backend
	app, _ = r.ResolveByTarget("10.0.1.10:9090")
	if app.ID != "app-b" {
		t.Errorf("exact match: got %q, want app-b", app.ID)
	}
}

func TestValidateConfig_InvalidSubnet(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}, Subnet: "not-a-cidr"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("invalid subnet should fail")
	}
}

func TestValidateConfig_ValidSubnet(t *testing.T) {
	cfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}, Subnet: "10.0.1.0/24"},
		},
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Errorf("valid subnet: %v", err)
	}
}
