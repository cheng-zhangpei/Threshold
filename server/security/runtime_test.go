package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/upstream"
	"testing"
)

// ============================================================
// NewRuntime
// ============================================================

func TestNewRuntime_ValidConfig(t *testing.T) {
	cfg := RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			},
		},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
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
				{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
				{ID: "app-a", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
			},
		},
	}

	_, err := NewRuntime(cfg)
	if err == nil {
		t.Error("invalid upstream should fail")
	}
}

func TestNewRuntime_NilConfig(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{Authz: &authz.AuthzConfig{DefaultPolicy: "deny"}})
	if err != nil {
		t.Fatalf("nil config: %v", err)
	}
	if rt == nil {
		t.Fatal("runtime should not be nil")
	}
}

// ============================================================
// Process
// ============================================================

func TestProcess_HTTP_RoutedToHTTPAdapter(t *testing.T) {
	upstreamCfg := &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"127.0.0.1:1"}},
		},
	}

	router, _ := upstream.NewRouter(upstreamCfg)
	pools := upstream.NewPoolManager(nil, upstreamCfg)
	defer pools.Close()

	injector := identity.NewInjector(nil)
	whitelist := authz.NewWhitelist(&authz.AuthzConfig{DefaultPolicy: "allow"})
	scrubber := filter.NewScrubber(nil)

	tokenMgr := authz.NewTokenManager("test-secret")
	httpAdapter := NewHTTPAdapter(router, pools, injector, whitelist, scrubber, tokenMgr)
	genericAdapter := NewGenericAdapter(router, pools)

	rt := &defaultRuntime{
		adapters: []Adapter{httpAdapter},
		fallback: genericAdapter,
	}

	httpPayload := []byte("GET /api/vms HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-1",
		DeviceUUID: "device-1",
		Target:     "127.0.0.1:1",
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	t.Logf("HTTP process: err=%v", resp.Err)
}

func TestProcess_Generic_Fallback(t *testing.T) {
	upstreamCfg := &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"127.0.0.1:1"}},
		},
	}

	router, _ := upstream.NewRouter(upstreamCfg)
	pools := upstream.NewPoolManager(nil, upstreamCfg)
	defer pools.Close()

	genericAdapter := NewGenericAdapter(router, pools)

	rt := &defaultRuntime{
		adapters: []Adapter{},
		fallback: genericAdapter,
	}

	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-2",
		DeviceUUID: "device-1",
		Target:     "127.0.0.1:1",
		RawPayload: []byte{0x54, 0x48, 0x01},
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	t.Logf("Generic process: err=%v", resp.Err)
}

func TestProcess_WithPoolManager(t *testing.T) {
	upstreamCfg := &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}

	mgrCfg := &upstream.PoolManagerConfig{
		Apps: []upstream.AppPoolConfig{
			{AppID: "app-a", LocalAddr: "10.0.1.1:0", MaxPerHost: 10},
			{AppID: "app-b", LocalAddr: "10.0.2.1:0", MaxPerHost: 10},
		},
	}

	rt, err := NewRuntime(RuntimeConfig{
		Upstream:    upstreamCfg,
		PoolManager: mgrCfg,
		Authz:       &authz.AuthzConfig{DefaultPolicy: "deny"},
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}

	// 验证 runtime 能创建（pool manager 配置正确）
	if rt == nil {
		t.Fatal("runtime should not be nil")
	}
}

// ============================================================
// Config
// ============================================================

func TestConfig_ToRuntimeConfig(t *testing.T) {
	cfg := &Config{
		Enabled: true,
		Upstream: upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			},
		},
		PoolManager: upstream.PoolManagerConfig{
			Apps: []upstream.AppPoolConfig{
				{AppID: "app-a", LocalAddr: "10.0.1.1:0"},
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
	if rtCfg.PoolManager == nil {
		t.Error("pool manager should not be nil")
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
