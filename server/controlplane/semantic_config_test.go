package controlplane

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"Threshold/pkg/config"
	"Threshold/pkg/storage"
	"Threshold/server/security"
	"Threshold/server/security/upstream"
)

func TestSemanticControlApplyRestoreAndAppMutation(t *testing.T) {
	// 真实 Runtime 验证配置不只是落盘：开启后，缺少业务边界的不透明入口必须拒绝。
	// 本测试不拨号后端，关闭后的兼容性只通过 PlanStream 的受控目标解析验证。
	const baseYAML = `security_runtime:
  enabled: true
  upstream:
    apps:
      - id: agent-app
        domains: [agent.example]
        backends: [127.0.0.1:18080]
`
	const semanticYAML = baseYAML + `  semantic_parsers:
    enabled: true
    parsers:
      - name: dialogue
        kind: user_agent_json
        app_id: agent-app
        path_prefix: /chat
        direction: request
        max_body_bytes: 16384
    identity:
      enabled: true
      bindings:
        - device_uuid: enrolled-device
          app_id: agent-app
          tenant_id: tenant-a
          subject_id: user-a
          subject_kind: user
          allowed_peers: [agent-b]
`
	ctx := context.Background()
	bootstrap, err := config.ParseServerConfig([]byte(baseYAML))
	if err != nil {
		t.Fatal(err)
	}
	newRuntime := func() security.Runtime {
		t.Helper()
		rt, err := security.NewRuntime(bootstrap.SecurityRuntime.ToSecurityRuntimeConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closer, ok := rt.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
		})
		return rt
	}
	dbPath := filepath.Join(t.TempDir(), "semantic-control.db")
	db, err := storage.NewBoltStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	versioned, err := storage.NewLocalVersionedStore(db)
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime()
	m, err := NewRuntimeConfigManager(ctx, versioned, rt, bootstrap.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Version != 1 {
		t.Fatal("bootstrap version must be 1")
	}
	if _, err := rt.(security.StreamPlanner).PlanStream(&security.StreamRequest{Target: "127.0.0.1:18080"}); err != nil {
		t.Fatal(err)
	}
	applied, err := m.Apply(ctx, 1, []byte(semanticYAML))
	if err != nil {
		t.Fatal(err)
	}
	if applied.Version != 2 || applied.SHA256 == "" {
		t.Fatalf("unexpected apply result: %+v", applied)
	}
	assertProtected := func(rt security.Runtime) {
		t.Helper()
		if _, err := rt.(security.StreamPlanner).PlanStream(&security.StreamRequest{Target: "127.0.0.1:18080"}); err == nil {
			t.Fatal("semantic-protected App accepted opaque stream")
		}
		response := rt.Process(&security.ForwardRequest{Target: "127.0.0.1:18080", RawPayload: []byte("opaque-agent-payload")})
		if response.Err == nil || !security.IsPolicyDeny(response.Err) {
			t.Fatalf("semantic-protected App accepted Generic path: %+v", response)
		}
		body := `{"agent_id":"agent-b","messages":[{"role":"user","content":"hello"}]}`
		raw := fmt.Sprintf("POST /chat HTTP/1.1\r\nHost: agent.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		response = rt.Process(&security.ForwardRequest{DeviceUUID: "unregistered-device", Target: "127.0.0.1:18080", RawPayload: []byte(raw)})
		if response.Err == nil || !strings.Contains(response.Err.Error(), "identity denied") {
			t.Fatalf("identity configuration not active: %+v", response)
		}
	}
	assertProtected(rt)
	// 单 App 更新必须保留完整 security_runtime 中的语义声明，不能意外关闭保护。
	updated, err := m.UpsertApp(ctx, 2, upstream.AppConfig{ID: "another-app", Domains: []string{"another.example"}, Backends: []string{"127.0.0.1:18081"}})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 3 {
		t.Fatalf("App update version=%d", updated.Version)
	}
	assertProtected(rt)
	assertPersistedParser := func(manager *RuntimeConfigManager) {
		t.Helper()
		meta, _, err := decodeRuntimeConfig(manager.CommittedSeed().Value)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _, err := parseRuntimeConfigYAML(meta.ConfigYAML)
		if err != nil {
			t.Fatal(err)
		}
		parsers := cfg.SecurityRuntime.SemanticParsers
		if !parsers.Enabled || len(parsers.Parsers) != 1 || parsers.Parsers[0].Name != "dialogue" || parsers.Parsers[0].Kind != "user_agent_json" || parsers.Parsers[0].AppID != "agent-app" || parsers.Parsers[0].MaxBodyBytes != 16384 {
			t.Fatalf("semantic configuration lost: %+v", parsers)
		}
		if parsers.Identity == nil || !parsers.Identity.Enabled || len(parsers.Identity.Bindings) != 1 || parsers.Identity.Bindings[0].AllowedPeers[0] != "agent-b" {
			t.Fatal("identity configuration lost")
		}
	}
	assertPersistedParser(m)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.NewBoltStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	versioned, err = storage.NewLocalVersionedStore(db)
	if err != nil {
		t.Fatal(err)
	}
	restoredRuntime := newRuntime()
	restored, err := NewRuntimeConfigManager(ctx, versioned, restoredRuntime, bootstrap.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Snapshot().Version != 3 {
		t.Fatal("restart lost committed version")
	}
	assertPersistedParser(restored)
	assertProtected(restoredRuntime)
	// 非法类型和删除仍被引用的 App，都不得推进版本或更改运行中的安全特性。
	before := restored.Snapshot()
	beforeValue := append([]byte(nil), restored.CommittedSeed().Value...)
	invalid := strings.Replace(semanticYAML, "kind: user_agent_json", "kind: invalid_parser", 1)
	if _, err := restored.Apply(ctx, before.Version, []byte(invalid)); err == nil {
		t.Fatal("invalid parser kind accepted")
	}
	if _, err := restored.DeleteApp(ctx, before.Version, "agent-app"); err == nil {
		t.Fatal("deleted App still referenced by active semantic parser")
	}
	if restored.Snapshot() != before || !bytes.Equal(beforeValue, restored.CommittedSeed().Value) {
		t.Fatal("rejected change modified committed snapshot")
	}
	assertProtected(restoredRuntime)
	// 显式关闭解析器后才恢复通用字节流能力，保持现有非语义 App 的兼容性。
	disabled := strings.Replace(semanticYAML, "semantic_parsers:\n    enabled: true", "semantic_parsers:\n    enabled: false", 1)
	result, err := restored.Apply(ctx, 3, []byte(disabled))
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 4 {
		t.Fatalf("disable version=%d", result.Version)
	}
	plan, err := restoredRuntime.(security.StreamPlanner).PlanStream(&security.StreamRequest{Target: "127.0.0.1:18080"})
	if err != nil || plan == nil || plan.AppID != "agent-app" {
		t.Fatalf("disabled parser did not restore Stream compatibility: plan=%+v err=%v", plan, err)
	}
}
