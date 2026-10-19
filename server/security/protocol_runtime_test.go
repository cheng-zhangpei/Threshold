package security

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/server/security/semantic"
)

func protocolRuntimeConfig(target, kind string) RuntimeConfig {
	cfg := semanticTestConfig(target, kind)
	in := semantic.Spec{Name: "protocol-in", Kind: kind, AppID: "support", PathPrefix: "/v1/support", Direction: semantic.Request, PeerID: "remote"}
	out := in
	out.Name = "protocol-out"
	out.Direction = semantic.Response
	cfg.SemanticParsers = &semantic.Config{Enabled: true, Parsers: []semantic.Spec{in, out}, Identity: &semantic.IdentityPolicy{Enabled: true, Bindings: []semantic.IdentityBinding{{DeviceUUID: "trusted-device", AppID: "support", TenantID: "tenant", SubjectID: "caller", SubjectKind: "agent", AllowedPeers: []string{"remote"}, AllowedActions: []string{"tools/call:search", "message/send"}}}}}
	return cfg
}

// 当前 Runtime 用读锁持有整条操作的同一代组件；Reload 等旧请求结束后发布。
// 验证不会出现“旧策略准入、新策略解释响应”的混代。该机制不承诺取消在途请求。
func TestProtocolReloadWaitsForInflightGeneration(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")
	cfg := protocolRuntimeConfig(target, semantic.MCPToolsJSON)
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()
	request := protocolRequest(target, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}`)
	done := make(chan *ForwardResponse, 1)
	go func() { done <- rt.Process(request) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not enter backend")
	}
	cfg.SemanticParsers.Identity.Bindings[0].AllowedActions = []string{"tools/call:other"}
	reloaded := make(chan error, 1)
	go func() { reloaded <- rt.Reload(cfg) }()
	select {
	case err := <-reloaded:
		close(release)
		t.Fatalf("published during old generation: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	select {
	case response := <-done:
		if response.Err != nil {
			t.Fatal(response.Err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old request stuck")
	}
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reload stuck")
	}
	if rt.Process(request).Err == nil {
		t.Fatal("new generation action revocation not enforced")
	}
}
func protocolRequest(target, body string) *ForwardRequest {
	req := semanticHTTPRequest(target, body)
	req.RawPayload = []byte(strings.Replace(string(req.RawPayload), "Content-Type: application/json\r\n", "Content-Type: application/json\r\nMCP-Protocol-Version: 2025-11-25\r\n", 1))
	return req
}

func TestProtocolAdaptersRealBackendAndResponseBoundary(t *testing.T) {
	for _, kind := range []string{semantic.MCPToolsJSON, semantic.A2ATextJSON} {
		t.Run(kind, func(t *testing.T) {
			var calls atomic.Int32
			var corrupt atomic.Bool
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Header.Get("X-App-ID") != "support" {
					t.Error("identity injection lost")
				}
				w.Header().Set("Content-Type", "application/json")
				id := "17"
				if corrupt.Load() {
					id = "18"
				}
				if kind == semantic.MCPToolsJSON {
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}`, id)
				} else {
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"kind":"message","role":"agent","messageId":"reply","parts":[{"kind":"text","text":"ok"}]}}`, id)
				}
			}))
			defer backend.Close()
			target := strings.TrimPrefix(backend.URL, "http://")
			cfg := protocolRuntimeConfig(target, kind)
			rt, err := NewRuntime(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.(*defaultRuntime).Close()
			body := `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"search","arguments":{"query":"hello"}}}`
			if kind == semantic.A2ATextJSON {
				body = `{"jsonrpc":"2.0","id":17,"method":"message/send","params":{"message":{"kind":"message","role":"user","messageId":"m1","parts":[{"kind":"text","text":"hello"}]}}}`
			}
			req := protocolRequest(target, body)
			result := rt.Process(req)
			if result.Err != nil || len(result.SemanticEvents) != 2 || calls.Load() != 1 {
				t.Fatalf("result=%v calls=%d", result.Err, calls.Load())
			}
			if result.SemanticEvents[0].Operation == nil {
				t.Fatal("operation missing")
			}
			bad := *req
			bad.DeviceUUID = "unregistered"
			if rt.Process(&bad).Err == nil || calls.Load() != 1 {
				t.Fatal("unbound caller reached backend")
			}
			bad = *req
			bad.RawPayload = []byte(strings.Replace(string(req.RawPayload), "POST ", "GET ", 1))
			if rt.Process(&bad).Err == nil || calls.Load() != 1 {
				t.Fatal("method gate bypass")
			}
			if kind == semantic.MCPToolsJSON {
				bad = *req
				bad.RawPayload = []byte(strings.Replace(string(req.RawPayload), "2025-11-25", "2024-11-05", 1))
				if rt.Process(&bad).Err == nil || calls.Load() != 1 {
					t.Fatal("version gate bypass")
				}
			}
			corrupt.Store(true)
			if result := rt.Process(req); result.Err == nil || !IsPolicyDeny(result.Err) || calls.Load() != 2 {
				t.Fatal("mismatched response released")
			}
			corrupt.Store(false)
			cfg.SemanticParsers.Profiles = []semantic.Profile{{Name: "restrict", Filters: []semantic.FilterSpec{{Name: "content-patterns", Args: map[string]any{"deny_patterns": []string{"hello"}}}}}}
			for i := range cfg.SemanticParsers.Parsers {
				cfg.SemanticParsers.Parsers[i].Profile = "restrict"
			}
			if err := rt.Reload(cfg); err != nil {
				t.Fatal(err)
			}
			if result := rt.Process(req); result.Err == nil || calls.Load() != 2 {
				t.Fatal("live policy did not deny before backend")
			}
			cfg.SemanticParsers.Profiles[0].Filters[0].Args["deny_patterns"] = []string{"["}
			if err := rt.Reload(cfg); err == nil {
				t.Fatal("invalid profile replaced active generation")
			}
			if result := rt.Process(req); result.Err == nil || calls.Load() != 2 {
				t.Fatal("failed reload removed protection")
			}
		})
	}
}

func TestProtocolHTTPResponseTransportRejected(t *testing.T) {
	for _, raw := range []string{"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n"} {
		if _, err := decodeProtocolHTTPResponse([]byte(raw)); err == nil {
			t.Fatal("unsupported response transport accepted")
		}
	}
}

func TestProtocolSenderRejectsStreamsAndSlowBodies(t *testing.T) {
	for _, kind := range []string{"sse", "slow-json", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			release := make(chan struct{})
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if kind == "sse" {
					w.Header().Set("Content-Type", "text/event-stream")
				} else {
					w.Header().Set("Content-Type", "application/json")
				}
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				if kind == "oversize" {
					fmt.Fprint(w, strings.Repeat("x", 2048))
				}
				<-release
			}))
			defer backend.Close()
			defer close(release)
			target := strings.TrimPrefix(backend.URL, "http://")
			cfg := protocolRuntimeConfig(target, semantic.MCPToolsJSON)
			if kind != "sse" {
				cfg.SemanticParsers.Parsers[1].ResponseTimeoutMS = 30
			}
			if kind == "oversize" {
				cfg.SemanticParsers.Parsers[1].MaxBodyBytes = 1024
			}
			rt, err := NewRuntime(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.(*defaultRuntime).Close()
			done := make(chan *ForwardResponse, 1)
			go func() {
				done <- rt.Process(protocolRequest(target, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}`))
			}()
			select {
			case result := <-done:
				if result.Err == nil {
					t.Fatal("unbounded response accepted")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stream/slow body blocked policy publication")
			}
		})
	}
}

func TestProtocolOperationReachesExternalPlugin(t *testing.T) {
	plugin := &dataPathPluginServer{allow: true}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")
	cfg := pluginRuntimeConfig(startDataPathPlugin(t, plugin), target)
	// 复用外部插件测试服务，但操作映射改为本轮 MCP 正文，不能沿用 Slack 字段。
	cfg.RuntimePlugins.Plugins[0].Operations[0].Params = map[string]string{"tool": "body.params.name"}
	cfg.SemanticParsers = protocolRuntimeConfig(target, semantic.MCPToolsJSON).SemanticParsers
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(*defaultRuntime).Close()
	result := rt.Process(protocolRequest(target, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"hello"}}}`))
	if result.Err != nil {
		t.Fatal(result.Err)
	}
	plugin.mu.Lock()
	defer plugin.mu.Unlock()
	operation := plugin.lastRequest.GetOperation().GetSemanticEvents()[0].GetProtocolOperation()
	if operation.GetAction() != "tools/call:search" || operation.GetVersion() != "2025-11-25" || operation.GetArgumentsJson() != `{"query":"hello"}` {
		t.Fatalf("facts lost: %v", operation)
	}
}
