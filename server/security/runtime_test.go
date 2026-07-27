package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/upstream"
	"testing"
)

// ============================================================
// NewRuntime 测试
// ============================================================

func TestNewRuntime_ValidConfig(t *testing.T) {
	cfg := RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
			},
		},
		Identity: nil,
		Authz:    nil,
		Filter:   nil,
	}

	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if rt == nil {
		t.Fatal("runtime should not be nil")
	}
}

func TestNewRuntime_InvalidUpstream(t *testing.T) {
	cfg := RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
				{ID: "app-a", Domains: []string{"b.example.com"}, Backend: "10.0.2.10:8080"}, // 重复 ID
			},
		},
	}

	_, err := NewRuntime(cfg)
	if err == nil {
		t.Error("invalid upstream should fail")
	}
}

func TestNewRuntime_NilConfig(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("nil config should not error: %v", err)
	}
	if rt == nil {
		t.Fatal("runtime should not be nil")
	}
}

// ============================================================
// Process 测试（HTTP 协议路由到 HTTP adapter）
// ============================================================

func TestProcess_HTTP_RoutedToHTTPAdapter(t *testing.T) {
	// 构建完整的 runtime
	upstreamCfg := &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "127.0.0.1:1"}, // 不可达，但够做路由测试
		},
	}

	router, _ := upstream.NewRouter(upstreamCfg)
	pool := upstream.NewPool(upstreamCfg)
	defer pool.Close()

	injector := identity.NewInjector(nil)
	whitelist := authz.NewWhitelist(&authz.AuthzConfig{DefaultPolicy: "allow"})
	scrubber := filter.NewScrubber(nil)

	httpAdapter := NewHTTPAdapter(router, pool, injector, whitelist, scrubber)
	genericAdapter := NewGenericAdapter(router, pool)

	rt := &defaultRuntime{
		adapters: []Adapter{httpAdapter},
		fallback: genericAdapter,
	}

	// HTTP 请求应该被 HTTP adapter 处理
	httpPayload := []byte("GET /api/vms HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-1",
		DeviceUUID: "device-1",
		Target:     "127.0.0.1:1",
		RawPayload: httpPayload,
	})

	// 应该返回错误（后端不可达），但不会 panic
	if resp == nil {
		t.Fatal("response should not be nil")
	}
	t.Logf("HTTP process result: err=%v", resp.Err)
}

func TestProcess_Generic_Fallback(t *testing.T) {
	upstreamCfg := &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "127.0.0.1:1"},
		},
	}

	router, _ := upstream.NewRouter(upstreamCfg)
	pool := upstream.NewPool(upstreamCfg)
	defer pool.Close()

	genericAdapter := NewGenericAdapter(router, pool)

	rt := &defaultRuntime{
		adapters: []Adapter{}, // 没有 HTTP adapter
		fallback: genericAdapter,
	}

	// 非 HTTP payload 应该走 generic
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-2",
		DeviceUUID: "device-1",
		Target:     "127.0.0.1:1",
		RawPayload: []byte{0x54, 0x48, 0x01}, // Threshold magic
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	t.Logf("Generic process result: err=%v", resp.Err)
}

// ============================================================
// Config 测试
// ============================================================

func TestConfig_ToRuntimeConfig(t *testing.T) {
	cfg := &Config{
		Enabled: true,
		Upstream: upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"a.example.com"}, Backend: "10.0.1.10:8080"},
			},
		},
		Identity: identity.Config{Header: "X-App-ID"},
		Authz:    authz.AuthzConfig{DefaultPolicy: "deny"},
		Filter: filter.FilterConfig{
			Apps: []filter.AppFilterConfig{
				{App: "app-a", StripHeaders: []string{"X-Debug"}},
			},
		},
	}

	rtCfg := cfg.ToRuntimeConfig()

	if rtCfg.Upstream == nil {
		t.Error("upstream should not be nil")
	}
	if rtCfg.Identity == nil {
		t.Error("identity should not be nil")
	}
	if rtCfg.Authz == nil {
		t.Error("authz should not be nil")
	}
	if rtCfg.Filter == nil {
		t.Error("filter should not be nil")
	}
}
