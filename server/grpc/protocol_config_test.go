package grpc

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/config"
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/storage"
	"Threshold/server/controlplane"
	"Threshold/server/security"
	"Threshold/server/token"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// 真实管理 RPC、版本 CAS、持久化恢复以及业务效果一起验证。测试 RPC 使用回环
// 明文而非部署 TLS，不能把本测试当成管理网络认证强度的验收。
func TestProtocolConfigurationRPCAndRecovery(t *testing.T) {
	var effects atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effects.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")
	base := fmt.Sprintf(`security_runtime:
  enabled: true
  upstream:
    apps:
      - id: agent-app
        domains: [agent.example]
        backends: [%s]
  semantic_parsers:
    enabled: true
    identity:
      enabled: true
      bindings:
        - app_id: agent-app
          device_uuid: device-a
          tenant_id: tenant-a
          subject_id: agent-a
          subject_kind: agent
          allowed_peers: [tool-service]
          allowed_actions: ['tools/call:search']
    parsers:
      - name: input
        kind: mcp_tools_json
        app_id: agent-app
        path_prefix: /mcp
        peer_id: tool-service
        direction: request
        profile: default
      - name: output
        kind: mcp_tools_json
        app_id: agent-app
        path_prefix: /mcp
        peer_id: tool-service
        direction: response
        profile: default
`, target)
	strict := strings.ReplaceAll(base, "profile: default", "profile: restrictive") + `    profiles:
      - name: restrictive
        filters:
          - name: content-patterns
            args:
              deny_patterns: [hello]
`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	db, err := storage.NewBoltStore(filepath.Join(dir, "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tokens, err := token.NewStore(db, filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	admin, _, err := tokens.Generate("protocol-admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseServerConfig([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	newRuntime := func() security.Runtime {
		t.Helper()
		rt, err := security.NewRuntime(cfg.SecurityRuntime.ToSecurityRuntimeConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rt.(interface{ Close() error }).Close() })
		return rt
	}
	rt := newRuntime()
	store, err := storage.NewLocalVersionedStore(db)
	if err != nil {
		t.Fatal(err)
	}
	m, err := controlplane.NewRuntimeConfigManager(ctx, store, rt, cfg.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	handler := &Handler{TokenStore: tokens, runtime: rt, runtimeConfig: m}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := googlegrpc.NewServer()
	pb.RegisterSecurityProxyServer(server, handler)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { server.Stop(); listener.Close(); <-done }()
	conn, err := googlegrpc.NewClient(listener.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewSecurityProxyClient(conn)
	request := func(runtime security.Runtime, allow bool) {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"hello"}}}`
		raw := fmt.Sprintf("POST /mcp HTTP/1.1\r\nHost: agent.example\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		result := runtime.Process(&security.ForwardRequest{DeviceUUID: "device-a", Target: target, RawPayload: []byte(raw)})
		if (result.Err == nil) != allow {
			t.Fatalf("allow=%t err=%v", allow, result.Err)
		}
	}
	request(rt, true)
	apply := func(auth string, version uint64, raw string) *pb.ReloadSecurityRuntimeResponse {
		t.Helper()
		result, err := client.ReloadSecurityRuntime(ctx, &pb.ReloadSecurityRuntimeRequest{Token: auth, ExpectedVersion: version, ConfigYaml: []byte(raw)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if apply("invalid", 1, strict).GetSuccess() {
		t.Fatal("unauthenticated policy change")
	}
	if result := apply(admin, 1, strict); !result.GetSuccess() || result.GetVersion() != 2 {
		t.Fatalf("strict not applied: %v", result)
	}
	request(rt, false)
	if apply(admin, 2, strings.Replace(strict, "content-patterns", "missing-plugin", 1)).GetSuccess() {
		t.Fatal("unknown plugin applied")
	}
	if apply(admin, 1, base).GetSuccess() {
		t.Fatal("stale CAS applied")
	}
	request(rt, false)
	if m.Snapshot().Version != 2 || effects.Load() != 1 {
		t.Fatal("failed updates changed policy/effects")
	}
	// 新 Runtime 从持久化快照恢复，不依赖进程中上轮的插件对象。
	restored := newRuntime()
	recovered, err := controlplane.NewRuntimeConfigManager(ctx, store, restored, cfg.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Snapshot().Version != 2 {
		t.Fatal("policy lost on restore")
	}
	request(restored, false)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := client.ReloadSecurityRuntime(ctx, &pb.ReloadSecurityRuntimeRequest{Token: admin, ExpectedVersion: 2, ConfigYaml: []byte(base)})
			if err != nil {
				t.Error(err)
			} else if result.GetSuccess() {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || m.Snapshot().Version != 3 {
		t.Fatal("concurrent CAS did not have exactly one winner")
	}
	request(rt, true)
	if effects.Load() != 2 {
		t.Fatalf("unexpected effects: %d", effects.Load())
	}
}
