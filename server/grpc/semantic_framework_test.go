package grpc

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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

// 跨越 adminctl 使用的生成客户端/RPC 边界，检查新参数确实改变后端访问行为。
// 这里使用回环明文 gRPC 仅测试控制逻辑，不把它算作管理面 TLS 的安全验收。
func TestSemanticFrameworkRPCChangesLivePosture(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); _, _ = w.Write([]byte("ok")) }))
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
    parsers:
      - name: dialogue
        kind: user_agent_json
        app_id: agent-app
        path_prefix: /chat
        direction: request
        profile: default
    identity:
      enabled: true
      bindings:
        - device_uuid: device-a
          app_id: agent-app
          tenant_id: tenant-a
          subject_id: user-a
          subject_kind: user
          allowed_peers: [agent-b]
`, target)
	strict := strings.Replace(base, "profile: default", "profile: task-required", 1) + `    profiles:
      - name: task-required
        filters:
          - name: required-claims
            args:
              fields: [task_id]
`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	db, err := storage.NewBoltStore(filepath.Join(dir, "rpc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tokens, err := token.NewStore(db, filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := tokens.Generate("framework-admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseServerConfig([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := security.NewRuntime(cfg.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(interface{ Close() error }).Close()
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
	defer func() { server.Stop(); _ = listener.Close(); <-done }()
	conn, err := googlegrpc.NewClient(listener.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewSecurityProxyClient(conn)
	request := func(task string, allow bool) {
		t.Helper()
		body := fmt.Sprintf(`{"agent_id":"agent-b","task_id":%q,"messages":[{"role":"user","content":"hello"}]}`, task)
		raw := fmt.Sprintf("POST /chat HTTP/1.1\r\nHost: agent.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		resp := rt.Process(&security.ForwardRequest{DeviceUUID: "device-a", Target: target, RawPayload: []byte(raw)})
		if (resp.Err == nil) != allow {
			t.Fatalf("allow=%t response=%+v", allow, resp)
		}
	}
	request("", true)
	bad, err := client.ReloadSecurityRuntime(ctx, &pb.ReloadSecurityRuntimeRequest{Token: "invalid", ExpectedVersion: 1, ConfigYaml: []byte(strict)})
	if err != nil || bad.GetSuccess() {
		t.Fatalf("unauthorized update: %v %v", bad, err)
	}
	applied, err := client.ReloadSecurityRuntime(ctx, &pb.ReloadSecurityRuntimeRequest{Token: adminToken, ExpectedVersion: 1, ConfigYaml: []byte(strict)})
	if err != nil || !applied.GetSuccess() || applied.GetVersion() != 2 {
		t.Fatalf("update failed: %v %v", applied, err)
	}
	request("", false)
	request("t1", true)
	stale, err := client.ReloadSecurityRuntime(ctx, &pb.ReloadSecurityRuntimeRequest{Token: adminToken, ExpectedVersion: 1, ConfigYaml: []byte(base)})
	if err != nil || stale.GetSuccess() {
		t.Fatalf("stale update accepted: %v %v", stale, err)
	}
	request("", false)
	if calls.Load() != 2 {
		t.Fatalf("unexpected backend effects: %d", calls.Load())
	}
}
