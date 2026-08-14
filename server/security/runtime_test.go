package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"fmt"
	"sync"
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

func TestRuntimeRegistersSidecarPipelineWithoutChangingDataPath(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars: &sidecar.Config{
			Enabled:    true,
			FailClosed: true,
			Sidecars: []sidecar.Spec{{
				Name: "sage-domain-payments", Type: "grpc", Endpoint: "127.0.0.1:50061",
				Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 50,
			}},
		},
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	aware, ok := rt.(SidecarAware)
	if !ok {
		t.Fatal("default runtime does not expose sidecar registrations")
	}
	registered := aware.Sidecars()
	if len(registered) != 1 {
		t.Fatalf("registered sidecars = %#v, want one", registered)
	}
	if got := registered[0]; got.Name != "sage-domain-payments" || got.Stage != sidecar.StageTransactional || !got.FailClosed {
		t.Fatalf("unexpected sidecar registration: %#v", got)
	}
	// Registration is intentionally non-invasive in this phase: requests do not
	// execute sidecars until the scenario/manifest contract is introduced.
	if response := rt.Process(nil); response == nil || response.Err == nil {
		t.Fatal("existing Process fail-closed behavior changed")
	}
}

func TestRuntimeReloadPublishesSidecarPipelineAtomically(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{Authz: &authz.AuthzConfig{DefaultPolicy: "deny"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.(SidecarAware).Sidecars(); len(got) != 0 {
		t.Fatalf("default sidecars = %#v, want none", got)
	}
	err = rt.Reload(RuntimeConfig{Sidecars: &sidecar.Config{
		Enabled: true,
		Sidecars: []sidecar.Spec{{
			Name: "sage", Type: "grpc", Endpoint: "127.0.0.1:50061",
			Stage: sidecar.StageTransactional, Enabled: true,
		}},
	}})
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := rt.(SidecarAware).Sidecars(); len(got) != 1 || got[0].Name != "sage" {
		t.Fatalf("reloaded sidecars = %#v", got)
	}
}

func TestTopologyReloadMarksExistingSAGEDomainStale(t *testing.T) {
	sidecars := &sidecar.Config{Enabled: true, Sidecars: []sidecar.Spec{{
		Name: "sage", Type: "grpc", Endpoint: "127.0.0.1:50061", Stage: sidecar.StageTransactional, Enabled: true,
	}}}
	domains := &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{
		ID: "support", Enabled: true, Sidecar: "sage", Manifest: "support.yaml", DomainVersion: "v1",
		Scope:       sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
		Invocations: []sagedomain.InvocationSpec{{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send"}},
	}}}
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
			ID: "support", Domains: []string{"support.example"}, Backends: []string{"127.0.0.1:18080"},
		}}}, Authz: &authz.AuthzConfig{DefaultPolicy: "deny"}, Sidecars: sidecars, SAGEDomains: domains,
		SAGEEnforcer: &fakeSAGEEnforcer{allowed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.(SAGEDomainAware).SAGEDomains(); len(got) != 1 || got[0].State != sagedomain.StateReady {
		t.Fatalf("initial domains = %#v", got)
	}
	err = rt.Reload(RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
		ID: "support", Domains: []string{"support.example"}, Backends: []string{"127.0.0.1:18081"},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	got := rt.(SAGEDomainAware).SAGEDomains()
	if len(got) != 1 || got[0].State != sagedomain.StateStale {
		t.Fatalf("domains after topology-only reload = %#v", got)
	}
}

func TestAtomicTopologyAndSAGEDomainReloadKeepsDomainActive(t *testing.T) {
	sidecars := &sidecar.Config{Enabled: true, Sidecars: []sidecar.Spec{{
		Name: "sage", Type: "grpc", Endpoint: "127.0.0.1:50061", Stage: sidecar.StageTransactional, Enabled: true,
	}}}
	domain := func(version string) *sagedomain.Config {
		return &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{
			ID: "support", Enabled: true, Sidecar: "sage", Manifest: "support.yaml", DomainVersion: version,
			Scope:       sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Invocations: []sagedomain.InvocationSpec{{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send"}},
		}}}
	}
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "support", Domains: []string{"support.example"}, Backends: []string{"127.0.0.1:18080"}}}},
		Authz:    &authz.AuthzConfig{DefaultPolicy: "deny"}, Sidecars: sidecars, SAGEDomains: domain("v1"),
		SAGEEnforcer: &fakeSAGEEnforcer{allowed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = rt.Reload(RuntimeConfig{
		Upstream:    &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "support", Domains: []string{"support.example"}, Backends: []string{"127.0.0.1:18081"}}}},
		SAGEDomains: domain("v2"), SAGEEnforcer: &fakeSAGEEnforcer{allowed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := rt.(SAGEDomainAware).SAGEDomains()
	if len(got) != 1 || got[0].State != sagedomain.StateReady || got[0].DomainVersion != "v2" {
		t.Fatalf("domains after atomic reload = %#v", got)
	}
}

func TestPlanStreamAuthorizesConfiguredTarget(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
			{ID: "redis", Domains: []string{"redis.example"}, Backends: []string{"127.0.0.1:6379"}},
		}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
	})
	if err != nil {
		t.Fatal(err)
	}
	planner, ok := rt.(StreamPlanner)
	if !ok {
		t.Fatal("default runtime does not implement StreamPlanner")
	}
	plan, err := planner.PlanStream(&StreamRequest{ConnID: "c1", DeviceUUID: "d1", Target: "127.0.0.1:6379"})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Target != "127.0.0.1:6379" || plan.AppID != "redis" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

func TestPlanStreamFailsClosedForUnknownTarget(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
			{ID: "redis", Domains: []string{"redis.example"}, Backends: []string{"127.0.0.1:6379"}},
		}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.(StreamPlanner).PlanStream(&StreamRequest{Target: "127.0.0.1:6380"}); err == nil {
		t.Fatal("unknown stream target was allowed")
	}
}

func TestReloadIsAllOrNothing(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
			{ID: "old", Domains: []string{"old.example"}, Backends: []string{"127.0.0.1:6379"}},
		}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()

	err = rt.Reload(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
			{ID: "new", Domains: []string{"new.example"}, Backends: []string{"127.0.0.1:6380"}},
		}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "invalid"},
	})
	if err == nil {
		t.Fatal("invalid reload succeeded")
	}

	planner := rt.(StreamPlanner)
	plan, err := planner.PlanStream(&StreamRequest{Target: "127.0.0.1:6379"})
	if err != nil || plan.AppID != "old" {
		t.Fatalf("old generation was not preserved: plan=%+v err=%v", plan, err)
	}
	if _, err := planner.PlanStream(&StreamRequest{Target: "127.0.0.1:6380"}); err == nil {
		t.Fatal("part of failed generation became visible")
	}
}

func TestReloadAndPlanStreamConcurrent(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
			{ID: "app-0", Domains: []string{"app.example"}, Backends: []string{"127.0.0.1:6379"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()

	const generations = 25
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < generations*10; i++ {
				_, _ = rt.(StreamPlanner).PlanStream(&StreamRequest{Target: "127.0.0.1:6379"})
			}
		}()
	}
	for i := 1; i <= generations; i++ {
		err := rt.Reload(RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
			{ID: fmt.Sprintf("app-%d", i), Domains: []string{"app.example"}, Backends: []string{"127.0.0.1:6379"}},
		}}})
		if err != nil {
			t.Fatalf("reload generation %d: %v", i, err)
		}
	}
	wg.Wait()
	plan, err := rt.(StreamPlanner).PlanStream(&StreamRequest{Target: "127.0.0.1:6379"})
	if err != nil || plan.AppID != "app-25" {
		t.Fatalf("unexpected final generation: plan=%+v err=%v", plan, err)
	}
}

func TestProcessNilAndClosedFailClosed(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	concrete := rt.(*defaultRuntime)
	if resp := rt.Process(nil); resp == nil || resp.Err == nil {
		t.Fatal("nil request did not fail closed")
	}
	if err := concrete.Close(); err != nil {
		t.Fatal(err)
	}
	if resp := rt.Process(&ForwardRequest{}); resp == nil || resp.Err == nil {
		t.Fatal("closed runtime accepted a request")
	}
	if err := rt.Reload(RuntimeConfig{}); err == nil {
		t.Fatal("closed runtime accepted a reload")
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
