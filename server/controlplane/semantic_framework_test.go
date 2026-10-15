package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"Threshold/pkg/config"
	"Threshold/pkg/storage"
	"Threshold/server/security"
)

// 通过真实配置管理入口更新策略，检查实际后端调用次数；不是只比较配置结构体。
func TestSemanticFrameworkControlApplyAndRestore(t *testing.T) {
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
	strict := strings.Replace(base, "profile: default", "profile: short", 1) + `    profiles:
      - name: short
        timeout_ms: 100
        filters:
          - name: message-policy
            args:
              max_content_bytes: 4
`
	ctx := context.Background()
	bootstrap, err := config.ParseServerConfig([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	newRuntime := func() security.Runtime {
		t.Helper()
		rt, err := security.NewRuntime(bootstrap.SecurityRuntime.ToSecurityRuntimeConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.(interface{ Close() error }).Close() })
		return rt
	}
	path := filepath.Join(t.TempDir(), "framework.db")
	db, err := storage.NewBoltStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := storage.NewLocalVersionedStore(db)
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime()
	m, err := NewRuntimeConfigManager(ctx, store, rt, bootstrap.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	request := func(rt security.Runtime, allow bool) {
		t.Helper()
		body := `{"agent_id":"agent-b","messages":[{"role":"user","content":"hello"}]}`
		raw := fmt.Sprintf("POST /chat HTTP/1.1\r\nHost: agent.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		resp := rt.Process(&security.ForwardRequest{ConnID: "c1", DeviceUUID: "device-a", Target: target, RawPayload: []byte(raw)})
		if (resp.Err == nil) != allow {
			t.Fatalf("allow=%t response=%+v", allow, resp)
		}
	}
	request(rt, true)
	if _, err := m.Apply(ctx, 1, []byte(strict)); err != nil {
		t.Fatal(err)
	}
	request(rt, false)
	if calls.Load() != 1 {
		t.Fatal("strict policy did not stop backend")
	}
	// 参数拼写错误必须被拒绝，且不推进已提交版本、不移除当前保护。
	invalid := strings.Replace(strict, "max_content_bytes", "max_content_bytez", 1)
	if _, err := m.Apply(ctx, 2, []byte(invalid)); err == nil {
		t.Fatal("unknown argument accepted")
	}
	if m.Snapshot().Version != 2 {
		t.Fatal("invalid apply advanced version")
	}
	request(rt, false)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.NewBoltStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err = storage.NewLocalVersionedStore(db)
	if err != nil {
		t.Fatal(err)
	}
	restoredRuntime := newRuntime()
	restored, err := NewRuntimeConfigManager(ctx, store, restoredRuntime, bootstrap.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Snapshot().Version != 2 {
		t.Fatal("restart lost profile version")
	}
	request(restoredRuntime, false)
	if _, err := restored.Apply(ctx, 1, []byte(base)); err == nil {
		t.Fatal("stale configuration overwrote policy")
	}
	if _, err := restored.Apply(ctx, 2, []byte(base)); err != nil {
		t.Fatal(err)
	}
	request(restoredRuntime, true)
	if calls.Load() != 2 {
		t.Fatalf("unexpected backend effects: %d", calls.Load())
	}
}
