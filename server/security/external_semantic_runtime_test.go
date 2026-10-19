package security

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"Threshold/pkg/proto/pb"
	"Threshold/server/security/semantic"
	"Threshold/server/security/semanticpipeline"
	"Threshold/server/security/semanticservice"
	"google.golang.org/grpc"
)

// 启动真正的 loopback gRPC 服务，不用假客户端替代传输边界。
// 测试中主动 Stop 可验证服务失联时网关不会回退为直接放行。
func startExternalSemanticRuntimeService(t *testing.T) (string, *grpc.Server) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterAgentSemanticPluginServer(server, semanticservice.NewGRPCServer())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	return listener.Addr().String(), server
}

func externalSemanticRuntimeConfig(target, endpoint string) RuntimeConfig {
	cfg := protocolRuntimeConfig(target, semantic.MCPToolsJSON)
	for i := range cfg.SemanticParsers.Parsers {
		cfg.SemanticParsers.Parsers[i].SemanticProfile = "clean"
	}
	cfg.SemanticParsers.ExternalPlugins = &semanticpipeline.Config{
		Enabled: true, FailClosed: true,
		Plugins: []semanticpipeline.Spec{
			{Name: "defaults", Endpoint: endpoint, Transport: "insecure", TimeoutMS: 500, ConfigJSON: json.RawMessage(`{}`)},
			{Name: "business", Endpoint: endpoint, Transport: "insecure", TimeoutMS: 500, ConfigJSON: json.RawMessage(`{"redact_patterns":["INTERNAL-MARKER"],"deny_patterns":["BLOCK-REQUEST"]}`)},
		},
		Profiles: []semanticpipeline.Profile{{Name: "clean", Analyze: []string{"defaults", "business"}, Transform: []string{"defaults", "business"}, Validate: []string{"defaults", "business"}}},
	}
	return cfg
}

// 覆盖真实数据路径：协议解析→外部有序 Hook 链→回填→重新授权→HTTP 后端，
// 再将响应按同一流程清洗后交付。两个实例共用服务但配置隔离，不能互相覆盖。
func TestExternalSemanticRuntimeRealRoundTrip(t *testing.T) {
	endpoint, service := startExternalSemanticRuntimeService(t)
	var calls atomic.Int32
	observed := make(chan map[string]any, 8)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error("backend received invalid JSON")
			w.WriteHeader(400)
			return
		}
		if r.Header.Get("X-App-ID") != "support" {
			t.Error("trusted app identity header changed")
		}
		observed <- body
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":17,"result":{"content":[{"type":"text","text":"reply@example.test Bearer demo-response INTERNAL-MARKER"}]}}`)
	}))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")
	runtime, err := NewRuntime(externalSemanticRuntimeConfig(target, endpoint))
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	request := protocolRequest(target, `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"search","arguments":{"query":"user@example.test Bearer demo-request INTERNAL-MARKER","limit":3}}}`)
	result := runtime.Process(request)
	if result.Err != nil {
		t.Fatalf("round trip failed before/after backend (calls=%d): %v", calls.Load(), result.Err)
	}
	if calls.Load() != 1 {
		t.Fatal("backend was not called exactly once")
	}
	got := <-observed
	params := got["params"].(map[string]any)
	arguments := params["arguments"].(map[string]any)
	if got["id"] != float64(17) || got["method"] != "tools/call" || params["name"] != "search" || arguments["limit"] != float64(3) {
		t.Fatal("protected action or RPC metadata changed")
	}
	if arguments["query"] != "[REDACTED] [REDACTED] [REDACTED]" {
		t.Fatal("backend received unclean request text")
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(result.Payload)), nil)
	if err != nil {
		t.Fatal(err)
	}
	responseBody, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err = json.Unmarshal(responseBody, &reply); err != nil {
		t.Fatal(err)
	}
	content := reply["result"].(map[string]any)["content"].([]any)[0].(map[string]any)
	if reply["id"] != float64(17) || content["type"] != "text" || content["text"] != "[REDACTED] [REDACTED] [REDACTED]" {
		t.Fatal("response text was not cleaned or metadata changed")
	}
	if len(result.SemanticEvents) != 2 {
		t.Fatal("request/response semantic evidence missing")
	}
	if bytes.Count(bytes.SplitN(result.Payload, []byte("\r\n\r\n"), 2)[0], []byte("Content-Length:")) != 1 {
		t.Fatal("rewritten response duplicated Content-Length")
	}

	// 显式拒绝模式不被 Transform 擦除；最终 Validate 必须在后端副作用之前失败。
	denied := protocolRequest(target, `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"search","arguments":{"query":"BLOCK-REQUEST"}}}`)
	if blocked := runtime.Process(denied); blocked.Err == nil || calls.Load() != 1 {
		t.Fatal("denied semantic request reached backend")
	}

	// 新代指向未监听的合法地址，使失败发生在激活握手而不只是配置格式校验。
	unused, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unreachable := unused.Addr().String()
	_ = unused.Close()
	badConfig := externalSemanticRuntimeConfig(target, unreachable)
	if err := runtime.Reload(badConfig); err == nil {
		t.Fatal("unreachable service replaced active runtime")
	}
	if old := runtime.Process(request); old.Err != nil || calls.Load() != 2 {
		t.Fatal("failed reload broke previous runtime generation")
	}
	<-observed

	// 服务退出后不能沿用旧的 Analyze/Validate 结果，更不能跳过算法继续转发。
	service.Stop()
	if stopped := runtime.Process(request); stopped.Err == nil || calls.Load() != 2 {
		t.Fatal("service outage failed open")
	}
}

// 一个原本允许的 URL 被清洗器改写后，不能继续复用原文的放行结果。
// 这里故意把允许域名替换为占位符，最终 action-policy 必须阻止实际发送。
func TestExternalSemanticRewriteReauthorizesFinalArguments(t *testing.T) {
	endpoint, _ := startExternalSemanticRuntimeService(t)
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":17,"result":{"content":[]}}`)
	}))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")
	cfg := externalSemanticRuntimeConfig(target, endpoint)
	cfg.SemanticParsers.ExternalPlugins.Plugins[0].ConfigJSON = json.RawMessage(`{"redact_patterns":["docs"]}`)
	cfg.SemanticParsers.Profiles = []semantic.Profile{{Name: "url-guard", Filters: []semantic.FilterSpec{{Name: "action-policy", Args: map[string]any{"rules": []any{map[string]any{"action": "tools/call:search", "allowed_arguments": []string{"url"}, "required_arguments": []string{"url"}, "url_arguments": []string{"url"}, "allowed_origins": []string{"https://docs.example"}}}}}}}}
	for i := range cfg.SemanticParsers.Parsers {
		cfg.SemanticParsers.Parsers[i].Profile = "url-guard"
	}
	runtime, err := NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	result := runtime.Process(protocolRequest(target, `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"search","arguments":{"url":"https://docs.example/page"}}}`))
	if result.Err == nil || calls.Load() != 0 {
		t.Fatal("changed argument reused authorization for the original URL")
	}
}
