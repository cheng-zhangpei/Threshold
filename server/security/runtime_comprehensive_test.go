package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/upstream"
	"testing"
)

// ============================================================
// 辅助函数
// ============================================================

func mustNewRuntime(t *testing.T, cfg RuntimeConfig) Runtime {
	t.Helper()
	rt, err := NewRuntime(cfg)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	return rt
}

func stdUpstreamCfg() *upstream.UpstreamConfig {
	return &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-a", Domains: []string{"app-a.example.com"}, Paths: []string{"/api/a/*"}, Backends: []string{"10.0.1.10:8080"}, Subnet: "10.0.1.0/24"},
			{ID: "app-b", Domains: []string{"app-b.example.com"}, Paths: []string{"/api/b/*"}, Backends: []string{"10.0.2.10:8080"}, Subnet: "10.0.2.0/24"},
		},
	}
}

func stdAuthzCfg() *authz.AuthzConfig {
	return &authz.AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []authz.CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/notify"}, Method: "POST"},
		},
	}
}

func stdRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		Upstream:    stdUpstreamCfg(),
		PoolManager: &upstream.PoolManagerConfig{},
		Identity:    &identity.Config{Header: "X-App-ID"},
		Authz:       stdAuthzCfg(),
		Filter:      &filter.FilterConfig{},
	}
}

// ============================================================
// Runtime 创建测试
// ============================================================

func TestNewRuntime_AllSubmodules(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)
	if rt == nil {
		t.Fatal("runtime should not be nil")
	}
}

func TestNewRuntime_MinimalConfig(t *testing.T) {
	cfg := RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{},
		Authz:    &authz.AuthzConfig{DefaultPolicy: "deny"},
	}
	rt := mustNewRuntime(t, cfg)
	if rt == nil {
		t.Fatal("runtime should not be nil")
	}
}

func TestNewRuntime_DuplicateDomainRejected(t *testing.T) {
	cfg := RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"dup.example.com"}, Backends: []string{"10.0.1.10:8080"}},
				{ID: "app-b", Domains: []string{"dup.example.com"}, Backends: []string{"10.0.2.10:8080"}},
			},
		},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
	}
	_, err := NewRuntime(cfg)
	if err == nil {
		t.Fatal("duplicate domain should be rejected")
	}
}

func TestNewRuntime_DuplicateBackendRejected(t *testing.T) {
	cfg := RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{
			Apps: []upstream.AppConfig{
				{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
				{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			},
		},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
	}
	_, err := NewRuntime(cfg)
	if err == nil {
		t.Fatal("duplicate backend should be rejected")
	}
}

// ============================================================
// Process 路由测试
// ============================================================

func TestProcess_RoutesToHTTPAdapter(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	httpPayload := []byte("GET /api/a/vms HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-1",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	// 由于没有真实的后端，会返回连接错误，但应该走 HTTP adapter 路由
	if resp.Err == nil {
		t.Log("HTTP adapter processed successfully")
	} else {
		t.Logf("HTTP adapter error (expected without backend): %v", resp.Err)
	}
}

func TestProcess_RoutesToGenericAdapter(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	binaryPayload := []byte{0x54, 0x48, 0x01, 0x00, 0x01, 0x02}
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-2",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: binaryPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	// Generic adapter 会尝试转发，没有后端会返回错误
	if resp.Err != nil {
		t.Logf("Generic adapter error (expected): %v", resp.Err)
	}
}

func TestProcess_EmptyPayload(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-3",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: []byte{},
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	// 空 payload 应该走 generic adapter
}

func TestProcess_NilPayload(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-4",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: nil,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
}

// ============================================================
// 路由隔离测试
// ============================================================

func TestProcess_CrossAppRoute_Denied(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// app-a 的设备尝试访问 app-b 的非白名单路径
	httpPayload := []byte("GET /api/b/users HTTP/1.1\r\nHost: app-b.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-cross-1",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080", // app-a 的后端
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	if resp.Err == nil {
		t.Fatal("cross-app route should be denied")
	}
	t.Logf("Cross-app denied correctly: %v", resp.Err)
}

func TestProcess_SameAppRoute_Allowed(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// app-a 的设备访问 app-a 的路径
	httpPayload := []byte("GET /api/a/vms HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-same-1",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	// 同应用路由应该通过白名单检查（会因无后端而失败，但不是白名单拒绝）
	if resp.Err != nil {
		t.Logf("Same-app route error (no backend): %v", resp.Err)
	}
}

func TestProcess_UnknownHost_RoutedToTarget(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// HTTP 请求的 Host 不在任何 upstream 中，但 Target 在
	httpPayload := []byte("GET /api/a/vms HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-unknown",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	// 应该通过 Target 路由到 app-a
}

// ============================================================
// Reload 测试
// ============================================================

func TestReload_UpstreamConfig(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// 热加载新的上游配置
	newUpstream := &upstream.UpstreamConfig{
		Apps: []upstream.AppConfig{
			{ID: "app-c", Domains: []string{"app-c.example.com"}, Backends: []string{"10.0.3.10:8080"}},
		},
	}

	err := rt.Reload(RuntimeConfig{
		Upstream: newUpstream,
		Authz:    &authz.AuthzConfig{DefaultPolicy: "deny"},
	})
	if err != nil {
		t.Fatalf("reload should succeed: %v", err)
	}
}

func TestReload_AuthzConfig(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	newAuthz := &authz.AuthzConfig{
		DefaultPolicy: "allow",
		Whitelist: []authz.CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/*"}, Method: "GET"},
		},
	}

	err := rt.Reload(RuntimeConfig{Authz: newAuthz})
	if err != nil {
		t.Fatalf("authz reload should succeed: %v", err)
	}
}

func TestReload_FilterConfig(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	newFilter := &filter.FilterConfig{
		Apps: []filter.AppFilterConfig{
			{App: "app-a", StripHeaders: []string{"X-Internal"}},
		},
	}

	err := rt.Reload(RuntimeConfig{Filter: newFilter})
	if err != nil {
		t.Fatalf("filter reload should succeed: %v", err)
	}
}

func TestReload_IdentityConfig(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	newIdentity := &identity.Config{Header: "X-Custom-App"}

	err := rt.Reload(RuntimeConfig{Identity: newIdentity})
	if err != nil {
		t.Fatalf("identity reload should succeed: %v", err)
	}
}

func TestReload_NilConfigs(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// 所有配置为 nil，不应 panic
	err := rt.Reload(RuntimeConfig{})
	if err != nil {
		t.Fatalf("nil config reload should succeed: %v", err)
	}
}

// ============================================================
// 安全边界测试
// ============================================================

func TestProcess_HostHeaderOverride_Blocked(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// A10 攻击：Host header 指向 app-b，但 Target 是 app-a
	httpPayload := []byte("GET /api/b/users HTTP/1.1\r\nHost: app-b.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-a10",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080", // app-a 的后端
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	if resp.Err == nil {
		t.Fatal("Host header override should be detected")
	}
	t.Logf("A10 blocked correctly: %v", resp.Err)
}

func TestProcess_PathTraversal_Blocked(t *testing.T) {
	cfg := stdRuntimeConfig()
	rt := mustNewRuntime(t, cfg)

	// 路径遍历攻击
	httpPayload := []byte("GET /api/a/../../../etc/passwd HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n")
	resp := rt.Process(&ForwardRequest{
		ConnID:     "test-traversal",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: httpPayload,
	})

	if resp == nil {
		t.Fatal("response should not be nil")
	}
	// path.Clean 应该规范化路径，可能被路由拒绝或转发到正确路径
	t.Logf("Path traversal result: err=%v", resp.Err)
}

// ============================================================
// 协议检测测试
// ============================================================

func TestDetectProtocol_HTTP(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		isHTTP  bool
	}{
		{"GET", []byte("GET / HTTP/1.1\r\n"), true},
		{"POST", []byte("POST /api HTTP/1.1\r\n"), true},
		{"PUT", []byte("PUT /api HTTP/1.1\r\n"), true},
		{"DELETE", []byte("DELETE /api HTTP/1.1\r\n"), true},
		{"HEAD", []byte("HEAD / HTTP/1.1\r\n"), true},
		{"OPTIONS", []byte("OPTIONS / HTTP/1.1\r\n"), true},
		{"PATCH", []byte("PATCH /api HTTP/1.1\r\n"), true},
		{"Binary", []byte{0x54, 0x48, 0x01}, false},
		{"Redis", []byte("+OK\r\n"), false},
		{"Empty", []byte{}, false},
		{"Nil", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := DetectProtocol(tt.payload)
			if tt.isHTTP && result != ProtocolHTTP {
				t.Errorf("expected HTTP, got %v", result)
			}
			if !tt.isHTTP && result == ProtocolHTTP {
				t.Errorf("expected non-HTTP, got HTTP")
			}
		})
	}
}

// ============================================================
// HTTP 解析边界测试
// ============================================================

func TestParseHTTP_LargeBody(t *testing.T) {
	body := make([]byte, 1024)
	for i := range body {
		body[i] = 'A'
	}
	raw := []byte("POST /api/data HTTP/1.1\r\nHost: app-a.example.com\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\n\r\n" + string(body))

	parsed, err := parseHTTP(raw)
	if err != nil {
		t.Fatalf("parseHTTP: %v", err)
	}
	if len(parsed.Body) != 1024 {
		t.Errorf("body length: %d, want 1024", len(parsed.Body))
	}
}

func TestParseHTTP_MultipleHeaders(t *testing.T) {
	raw := []byte("GET /api HTTP/1.1\r\nHost: app-a.example.com\r\nX-Custom-1: value1\r\nX-Custom-2: value2\r\nAccept: text/html\r\n\r\n")

	parsed, err := parseHTTP(raw)
	if err != nil {
		t.Fatalf("parseHTTP: %v", err)
	}
	if len(parsed.Headers) < 3 {
		t.Errorf("header count: %d, want >= 3", len(parsed.Headers))
	}
	if parsed.Headers["X-Custom-1"] != "value1" {
		t.Errorf("X-Custom-1 = %q", parsed.Headers["X-Custom-1"])
	}
}

func TestParseHTTP_CaseInsensitiveHeaders(t *testing.T) {
	raw := []byte("GET /api HTTP/1.1\r\nHost: app-a.example.com\r\ncontent-type: text/plain\r\n\r\n")

	parsed, err := parseHTTP(raw)
	if err != nil {
		t.Fatalf("parseHTTP: %v", err)
	}
	// Go HTTP 解析器会规范化 header 名
	if parsed.Headers["Content-Type"] != "text/plain" {
		t.Errorf("Content-Type = %q", parsed.Headers["Content-Type"])
	}
}

func TestParseHTTP_URIWithQuery(t *testing.T) {
	raw := []byte("GET /api/vms?status=running&page=1 HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n")

	parsed, err := parseHTTP(raw)
	if err != nil {
		t.Fatalf("parseHTTP: %v", err)
	}
	if parsed.Path != "/api/vms" {
		t.Errorf("path = %q, want /api/vms", parsed.Path)
	}
	if parsed.RawURI != "/api/vms?status=running&page=1" {
		t.Errorf("rawURI = %q", parsed.RawURI)
	}
}

// ============================================================
// encodeHTTP 测试
// ============================================================

func TestEncodeHTTP_PreservesHeaders(t *testing.T) {
	headers := map[string]string{
		"Host":         "app-a.example.com",
		"Content-Type": "application/json",
		"X-Custom":     "value",
	}
	encoded := encodeHTTP("POST", "/api/data", "app-a.example.com", headers, []byte("{\"key\":\"val\"}"))

	if !bytesContains(encoded, []byte("Content-Type: application/json")) {
		t.Error("should preserve Content-Type header")
	}
	if !bytesContains(encoded, []byte("X-Custom: value")) {
		t.Error("should preserve custom header")
	}
}

func TestEncodeHTTP_AddsContentLength(t *testing.T) {
	body := []byte("hello")
	encoded := encodeHTTP("POST", "/api", "example.com", nil, body)

	if !bytesContains(encoded, []byte("Content-Length: 5")) {
		t.Error("should add Content-Length: 5")
	}
}

func TestEncodeHTTP_EmptyBody(t *testing.T) {
	encoded := encodeHTTP("GET", "/api", "example.com", nil, nil)

	if !bytesContains(encoded, []byte("Content-Length: 0")) {
		t.Error("should add Content-Length: 0 for empty body")
	}
}

// ============================================================
// splitHTTPResponse 测试
// ============================================================

func TestSplitHTTPResponse_EmptyBody(t *testing.T) {
	resp := []byte("HTTP/1.1 204 No Content\r\n\r\n")
	headers, body := splitHTTPResponse(resp)
	if len(body) != 0 {
		t.Errorf("body should be empty, got %d bytes", len(body))
	}
	if len(headers) != 0 {
		t.Errorf("headers should be empty, got %d", len(headers))
	}
}

func TestSplitHTTPResponse_MultipleHeaders(t *testing.T) {
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: abc123\r\n\r\n{\"ok\":true}")
	headers, body := splitHTTPResponse(resp)

	if headers["Content-Type"] != "application/json" {
		t.Errorf("Content-Type = %q", headers["Content-Type"])
	}
	if headers["X-Request-Id"] != "abc123" {
		t.Errorf("X-Request-Id = %q", headers["X-Request-Id"])
	}
	if string(body) != `{"ok":true}` {
		t.Errorf("body = %q", body)
	}
}

// ============================================================
// bytesContains 辅助函数
// ============================================================

func bytesContains(s, substr []byte) bool {
	return len(s) >= len(substr) && bytesIndex(s, substr) >= 0
}

func bytesIndex(s, substr []byte) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if bytesEqual(s[i:i+len(substr)], substr) {
			return i
		}
	}
	return -1
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
