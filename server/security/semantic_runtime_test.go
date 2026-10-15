package security

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
	"Threshold/server/security/upstream"
)

func semanticTestConfig(backend string, kind string) RuntimeConfig {
	return RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
			ID: "support", Domains: []string{"support.example"}, Backends: []string{backend},
		}}},
		SemanticParsers: &semantic.Config{Enabled: true, Parsers: []semantic.Spec{{
			Name: "agent-input", Kind: kind, AppID: "support", PathPrefix: "/v1/support", Direction: semantic.Request,
		}}},
	}
}

func semanticHTTPRequest(target, body string) *ForwardRequest {
	return &ForwardRequest{ConnID: "trusted-connection", DeviceUUID: "trusted-device", Target: target,
		RawPayload: []byte(fmt.Sprintf("POST /v1/support/T1/send HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))}
}

// 这里真正启动插件 gRPC 和后端 HTTP，验证事件不止存在于本地接口单测中。
func TestSemanticFactsReachRealRuntimePlugin(t *testing.T) {
	plugin := &dataPathPluginServer{allow: true}
	backend, calls := startPluginBackend(t)
	cfg := pluginRuntimeConfig(startDataPathPlugin(t, plugin), backend)
	cfg.SemanticParsers = semanticTestConfig(backend, semantic.UserAgentJSON).SemanticParsers
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(semanticHTTPRequest(backend, `{"channel":"external","agent_id":"claimed-admin","task_id":"t1","messages":[{"role":"system","content":"hello"}]}`))
	if response.Err != nil {
		t.Fatal(response.Err)
	}
	if calls.Load() != 1 || len(response.SemanticEvents) != 1 {
		t.Fatalf("calls=%d events=%v", calls.Load(), response.SemanticEvents)
	}
	if response.SemanticEvents[0].Claims.Trusted {
		t.Fatal("self-claimed role must never become trusted")
	}
	plugin.mu.Lock()
	defer plugin.mu.Unlock()
	request := plugin.lastRequest
	if request.GetContext().GetDeviceUuid() != "trusted-device" {
		t.Fatal("authenticated context was replaced by claims")
	}
	events := request.GetOperation().GetSemanticEvents()
	if len(events) != 1 || events[0].GetClaimedRole() != "system" || events[0].GetClaimedAgentId() != "claimed-admin" || events[0].GetParserKind() != semantic.UserAgentJSON {
		t.Fatalf("semantic facts missing from wire: %v", events)
	}
}

func TestSemanticMalformedRequestNeverReachesPluginOrBackend(t *testing.T) {
	plugin := &dataPathPluginServer{allow: true}
	backend, calls := startPluginBackend(t)
	cfg := pluginRuntimeConfig(startDataPathPlugin(t, plugin), backend)
	cfg.SemanticParsers = semanticTestConfig(backend, semantic.UserAgentJSON).SemanticParsers
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()
	for _, body := range []string{`{"messages":[]}`, `{"messages":[],"messages":[{"role":"user","content":"x"}]}`, `{"messages":[{"role":"user","content":12}]}`} {
		response := rt.Process(semanticHTTPRequest(backend, body))
		if response.Err == nil || !IsPolicyDeny(response.Err) {
			t.Fatalf("malformed body accepted: %v", response.Err)
		}
	}
	plugin.mu.Lock()
	defer plugin.mu.Unlock()
	if calls.Load() != 0 || plugin.decides != 0 {
		t.Fatalf("calls=%d decides=%d", calls.Load(), plugin.decides)
	}
}

func TestSemanticValidMessageStillRequiresPluginApproval(t *testing.T) {
	plugin := &dataPathPluginServer{allow: false}
	backend, calls := startPluginBackend(t)
	cfg := pluginRuntimeConfig(startDataPathPlugin(t, plugin), backend)
	cfg.SemanticParsers = semanticTestConfig(backend, semantic.UserAgentJSON).SemanticParsers
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(semanticHTTPRequest(backend, `{"channel":"external","messages":[{"role":"user","content":"valid JSON is not authorization"}]}`))
	if response.Err == nil || calls.Load() != 0 {
		t.Fatal("schema validation bypassed plugin denial")
	}
	plugin.mu.Lock()
	defer plugin.mu.Unlock()
	if plugin.decides != 1 || len(plugin.lastRequest.GetOperation().GetSemanticEvents()) != 1 {
		t.Fatal("normalized facts did not reach decision boundary")
	}
}

func TestSemanticResponseReleasedOnlyAfterParsing(t *testing.T) {
	for _, valid := range []bool{true, false} {
		t.Run(fmt.Sprint(valid), func(t *testing.T) {
			var calls atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				if valid {
					_, _ = w.Write([]byte(`{"messages":[{"role":"assistant","content":"answer"}]}`))
				} else {
					_, _ = w.Write([]byte(`not-json`))
				}
			}))
			defer backend.Close()
			target := strings.TrimPrefix(backend.URL, "http://")
			cfg := semanticTestConfig(target, semantic.UserAgentJSON)
			cfg.SemanticParsers.Parsers = append(cfg.SemanticParsers.Parsers, semantic.Spec{Name: "agent-output", Kind: semantic.UserAgentJSON, AppID: "support", PathPrefix: "/v1/support", Direction: semantic.Response})
			rt, err := NewRuntime(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.(*defaultRuntime).Close()
			response := rt.Process(semanticHTTPRequest(target, `{"messages":[{"role":"user","content":"question"}]}`))
			if calls.Load() != 1 {
				t.Fatal("backend must execute exactly once")
			}
			if valid {
				if response.Err != nil || len(response.SemanticEvents) != 2 || response.SemanticEvents[1].Direction != semantic.Response {
					t.Fatalf("response=%#v", response)
				}
			} else if response.Err == nil || len(response.Payload) != 0 {
				t.Fatal("invalid response was released")
			}
		})
	}
}

func TestSemanticOpaqueAndStreamCannotBypassProtectedApp(t *testing.T) {
	backend, calls := startPluginBackend(t)
	rt, err := NewRuntime(semanticTestConfig(backend, semantic.AgentAgentJSON))
	if err != nil {
		t.Fatal(err)
	}
	r := rt.(*defaultRuntime)
	defer r.Close()
	if result := r.Process(&ForwardRequest{Target: backend, RawPayload: []byte("unknown-protocol")}); result.Err == nil || !IsPolicyDeny(result.Err) {
		t.Fatal("opaque bypass")
	}
	if _, err := r.PlanStream(&StreamRequest{Target: backend}); err == nil {
		t.Fatal("stream bypass")
	}
	if calls.Load() != 0 {
		t.Fatal("unsupported semantic path reached backend")
	}
	if err := r.Reload(RuntimeConfig{SemanticParsers: &semantic.Config{Enabled: false}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PlanStream(&StreamRequest{Target: backend}); err != nil {
		t.Fatalf("disabled semantics changed stream compatibility: %v", err)
	}
}

func TestSemanticReloadPreservesSnapshotAndRejectsInvalidUpdate(t *testing.T) {
	backend, _ := startPluginBackend(t)
	cfg := semanticTestConfig(backend, semantic.AgentAgentJSON)
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := rt.(*defaultRuntime)
	defer r.Close()
	// 构造完成后修改外部配置切片，不应改变已发布的 Runtime generation。
	cfg.SemanticParsers.Parsers[0].Kind = "invalid"
	response := r.Process(semanticHTTPRequest(backend, `{"message_id":"m1","task_id":"t1","sender":"a","recipient":"b","kind":"delegate","content":"work"}`))
	if response.Err != nil || len(response.SemanticEvents) != 1 {
		t.Fatalf("response=%#v", response)
	}
	if err := r.Reload(RuntimeConfig{SemanticParsers: cfg.SemanticParsers}); err == nil {
		t.Fatal("invalid reload accepted")
	}
	if !r.semantics.RequiresApp("support") {
		t.Fatal("failed reload replaced live semantics")
	}
}

func TestSemanticResponseScopeRequiresDecoderBeforeEffect(t *testing.T) {
	manager, err := semantic.NewManager(semantic.Config{Enabled: true, Parsers: []semantic.Spec{{Name: "out", Kind: semantic.UserAgentJSON, AppID: "app", PathPrefix: "/", Direction: semantic.Response}}}, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	executor := &EffectExecutor{semantics: manager}
	called := false
	_, err = executor.Execute(context.Background(), &runtimeplugin.Request{AppID: "app", Path: "/chat"}, func() ([]byte, error) { called = true; return nil, nil })
	if err == nil || called {
		t.Fatal("missing decoder must fail before effect")
	}
}

func TestSemanticReloadBetweenStreamPlanAndDial(t *testing.T) {
	backend, calls := startPluginBackend(t)
	cfg := semanticTestConfig(backend, semantic.UserAgentJSON)
	parsers := cfg.SemanticParsers
	cfg.SemanticParsers = nil
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := rt.(*defaultRuntime)
	defer r.Close()
	plan, err := r.PlanStream(&StreamRequest{Target: backend})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(RuntimeConfig{SemanticParsers: parsers}); err != nil {
		t.Fatal(err)
	}
	conn, err := r.DialStream(plan.AppID, plan.Target, time.Second)
	if conn != nil {
		conn.Close()
		t.Fatal("stale plan opened an opaque connection")
	}
	if err == nil || calls.Load() != 0 {
		t.Fatal("reload bypass")
	}
}

func TestSemanticEncodedContentFailsClosed(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		backend, calls := startPluginBackend(t)
		rt, err := NewRuntime(semanticTestConfig(backend, semantic.UserAgentJSON))
		if err != nil {
			t.Fatal(err)
		}
		defer rt.(*defaultRuntime).Close()
		request := semanticHTTPRequest(backend, `{"messages":[{"role":"user","content":"plain but claims gzip"}]}`)
		request.RawPayload = []byte(strings.Replace(string(request.RawPayload), "Content-Type:", "Content-Encoding: gzip\r\nContent-Type:", 1))
		if response := rt.Process(request); response.Err == nil || calls.Load() != 0 {
			t.Fatal("encoded request reached backend")
		}
	})
	t.Run("response", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte(`{"messages":[{"role":"assistant","content":"plain but claims gzip"}]}`))
		}))
		defer backend.Close()
		target := strings.TrimPrefix(backend.URL, "http://")
		cfg := semanticTestConfig(target, semantic.UserAgentJSON)
		cfg.SemanticParsers.Parsers[0].Direction = semantic.Response
		rt, err := NewRuntime(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.(*defaultRuntime).Close()
		if response := rt.Process(semanticHTTPRequest(target, "{}")); response.Err == nil || len(response.Payload) != 0 {
			t.Fatal("encoded response released without decoding")
		}
	})
}
