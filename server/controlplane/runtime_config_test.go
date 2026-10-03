package controlplane

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"Threshold/pkg/config"
	"Threshold/pkg/storage"
	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/upstream"
)

type recordingRuntime struct {
	mu      sync.Mutex
	reloads []security.RuntimeConfig
	fail    bool
}

type failingVersionedStore struct {
	storage.VersionedStore
	fail bool
}

func (s *failingVersionedStore) CompareAndSwap(ctx context.Context, bucket string, key []byte, expectedVersion uint64, value []byte) (storage.VersionedValue, error) {
	if s.fail {
		return storage.VersionedValue{}, errors.New("injected persistence failure")
	}
	return s.VersionedStore.CompareAndSwap(ctx, bucket, key, expectedVersion, value)
}

func (r *recordingRuntime) Process(*security.ForwardRequest) *security.ForwardResponse {
	return &security.ForwardResponse{}
}

func (r *recordingRuntime) Reload(cfg security.RuntimeConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("injected reload failure")
	}
	r.reloads = append(r.reloads, cfg)
	return nil
}

func (r *recordingRuntime) lastAppID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reloads) == 0 || r.reloads[len(r.reloads)-1].Upstream == nil || len(r.reloads[len(r.reloads)-1].Upstream.Apps) == 0 {
		return ""
	}
	return r.reloads[len(r.reloads)-1].Upstream.Apps[0].ID
}

func TestRuntimeConfigManagerApplyPersistsAndRestores(t *testing.T) {
	bolt, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	versioned, _ := storage.NewLocalVersionedStore(bolt)
	bootstrap := config.SecurityRuntimeConfig{Enabled: true}
	runtime := &recordingRuntime{}
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, runtime, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if got := manager.Snapshot().Version; got != 1 {
		t.Fatalf("bootstrap version=%d, want 1", got)
	}

	raw := []byte("security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-next\n        domains: [next.example]\n        backends: [127.0.0.1:8080]\n")
	applied, err := manager.Apply(context.Background(), 1, raw)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Version != 2 || runtime.lastAppID() != "app-next" || applied.SHA256 == "" {
		t.Fatalf("unexpected apply result: snapshot=%#v app=%q", applied, runtime.lastAppID())
	}

	restoredRuntime := &recordingRuntime{}
	restored, err := NewRuntimeConfigManager(context.Background(), versioned, restoredRuntime, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Snapshot().Version != 2 || restoredRuntime.lastAppID() != "app-next" {
		t.Fatalf("restore did not publish persisted config: snapshot=%#v app=%q", restored.Snapshot(), restoredRuntime.lastAppID())
	}
}

func TestRuntimeConfigSecurityModePersistsAndSurvivesAppUpdate(t *testing.T) {
	bolt, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "mode.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	store, _ := storage.NewLocalVersionedStore(bolt)
	m, err := NewRuntimeConfigManager(context.Background(), store, &recordingRuntime{}, config.SecurityRuntimeConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Apply(context.Background(), 1, []byte("security_runtime:\n  enabled: true\n  cluster_security:\n    mode: relaxed\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertApp(context.Background(), 2, upstream.AppConfig{ID: "test", Domains: []string{"test.local"}, Backends: []string{"127.0.0.1:8080"}}); err != nil {
		t.Fatal(err)
	}
	restored, err := NewRuntimeConfigManager(context.Background(), store, &recordingRuntime{}, config.SecurityRuntimeConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	meta, _, err := decodeRuntimeConfig(restored.CommittedSeed().Value)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := parseRuntimeConfigYAML(meta.ConfigYAML)
	if err != nil || cfg.SecurityRuntime.ClusterSecurity.EffectiveMode() != config.ClusterSecurityRelaxed || restored.Snapshot().Version != 3 {
		t.Fatal("App update/restore lost shared security mode", cfg, err)
	}
	if _, err := restored.Apply(context.Background(), 3, []byte("security_runtime:\n  enabled: true\n  cluster_security:\n    mode: invalid\n")); err == nil {
		t.Fatal("invalid dynamic mode accepted")
	}
	if restored.Snapshot().Version != 3 {
		t.Fatal("invalid mode advanced version")
	}
}

func TestRuntimeConfigManagerRejectsStaleAndInvalidUpdates(t *testing.T) {
	bolt, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	versioned, _ := storage.NewLocalVersionedStore(bolt)
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, &recordingRuntime{}, config.SecurityRuntimeConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	valid := []byte("security_runtime:\n  enabled: true\n")
	if _, err := manager.Apply(context.Background(), 0, valid); !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("expected stale update conflict, got %v", err)
	}
	if _, err := manager.Apply(context.Background(), 1, []byte("security_runtime:\n  enabled: false\n")); err == nil {
		t.Fatal("expected dynamic disable to be rejected")
	}
	if got := manager.Snapshot().Version; got != 1 {
		t.Fatalf("rejected updates changed version to %d", got)
	}
}

func TestRuntimeConfigManagerChangesLiveStreamRouting(t *testing.T) {
	const initialYAML = "security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-a\n        domains: [a.example]\n        backends: [10.0.1.10:8080]\n"
	const nextYAML = "security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-b\n        domains: [b.example]\n        backends: [10.0.2.10:8080]\n"
	initial, err := config.ParseServerConfig([]byte(initialYAML))
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := security.NewRuntime(initial.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := runtime.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	bolt, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	versioned, _ := storage.NewLocalVersionedStore(bolt)
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, runtime, initial.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	planner := runtime.(security.StreamPlanner)
	if plan, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.1.10:8080"}); err != nil || plan.AppID != "app-a" {
		t.Fatalf("initial route: plan=%#v err=%v", plan, err)
	}
	if _, err := manager.Apply(context.Background(), 1, []byte(nextYAML)); err != nil {
		t.Fatal(err)
	}
	if _, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.1.10:8080"}); err == nil {
		t.Fatal("old route remained active after replacement")
	}
	if plan, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.2.10:8080"}); err != nil || plan.AppID != "app-b" {
		t.Fatalf("updated route: plan=%#v err=%v", plan, err)
	}
}

func TestRuntimeConfigManagerRollsBackRuntimeWhenPersistenceFails(t *testing.T) {
	bolt, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	local, _ := storage.NewLocalVersionedStore(bolt)
	versioned := &failingVersionedStore{VersionedStore: local}
	runtime := &recordingRuntime{}
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, runtime, config.SecurityRuntimeConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	versioned.fail = true
	raw := []byte("security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-uncommitted\n        domains: [uncommitted.example]\n        backends: [127.0.0.1:8080]\n")
	if _, err := manager.Apply(context.Background(), 1, raw); err == nil {
		t.Fatal("expected persistence failure")
	}
	if manager.Snapshot().Version != 1 {
		t.Fatalf("failed commit changed version: %#v", manager.Snapshot())
	}
	if runtime.lastAppID() != "" {
		t.Fatalf("runtime did not roll back bootstrap config; active app=%q", runtime.lastAppID())
	}
}

func TestRuntimeConfigManagerAppCRUD(t *testing.T) {
	const initialYAML = "security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-a\n        domains: [a.example]\n        backends: [10.0.1.10:8080]\n"
	initial, err := config.ParseServerConfig([]byte(initialYAML))
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := security.NewRuntime(initial.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := runtime.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	bolt, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	versioned, _ := storage.NewLocalVersionedStore(bolt)
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, runtime, initial.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}

	created, err := manager.UpsertApp(context.Background(), 1, upstream.AppConfig{
		ID: "app-b", Domains: []string{"b.example"}, Paths: []string{"/api/b/*"}, Backends: []string{"10.0.2.10:8080"},
	})
	if err != nil || created.Version != 2 {
		t.Fatalf("upsert: snapshot=%#v err=%v", created, err)
	}
	app, snapshot, found, err := manager.GetApp("app-b")
	if err != nil || !found || snapshot.Version != 2 || app.Backends[0] != "10.0.2.10:8080" {
		t.Fatalf("get app: app=%#v snapshot=%#v found=%t err=%v", app, snapshot, found, err)
	}
	apps, _, err := manager.ListApps()
	if err != nil || len(apps) != 2 || apps[0].ID != "app-a" || apps[1].ID != "app-b" {
		t.Fatalf("list apps: apps=%#v err=%v", apps, err)
	}
	deleted, err := manager.DeleteApp(context.Background(), 2, "app-a")
	if err != nil || deleted.Version != 3 {
		t.Fatalf("delete: snapshot=%#v err=%v", deleted, err)
	}
	if _, _, found, err := manager.GetApp("app-a"); err != nil || found {
		t.Fatalf("deleted app still visible: found=%t err=%v", found, err)
	}
	if planner := runtime.(security.StreamPlanner); planner != nil {
		if _, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.1.10:8080"}); err == nil {
			t.Fatal("deleted app route remained active")
		}
		if plan, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.2.10:8080"}); err != nil || plan.AppID != "app-b" {
			t.Fatalf("new app route: plan=%#v err=%v", plan, err)
		}
	}
}

func TestRuntimeConfigManagerRejectsReferencedAppDelete(t *testing.T) {
	const raw = "security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-a\n        domains: [a.example]\n        backends: [10.0.1.10:8080]\n      - id: app-b\n        domains: [b.example]\n        backends: [10.0.2.10:8080]\n  cross_app:\n    default_policy: deny\n    whitelist:\n      - from: app-a\n        to: app-b\n        method: GET\n        paths: [/api/*]\n"
	cfg, err := config.ParseServerConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := security.NewRuntime(cfg.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := runtime.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	bolt, _ := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	defer bolt.Close()
	versioned, _ := storage.NewLocalVersionedStore(bolt)
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, runtime, cfg.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.DeleteApp(context.Background(), 1, "app-a"); err == nil {
		t.Fatal("expected referenced App deletion to be rejected")
	}
	if manager.Snapshot().Version != 1 {
		t.Fatalf("rejected delete changed version: %#v", manager.Snapshot())
	}
}

func TestRuntimeConfigManagerIssuesTokenFromConfiguredRule(t *testing.T) {
	const raw = "security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app-a\n        domains: [a.example]\n        backends: [10.0.1.10:8080]\n      - id: app-b\n        domains: [b.example]\n        backends: [10.0.2.10:8080]\n  cross_app:\n    default_policy: deny\n    token_secret: test-control-plane-secret\n    whitelist:\n      - from: app-a\n        to: app-b\n        method: POST\n        paths: [/api/b/*]\n        token_ttl: 5m\n"
	cfg, err := config.ParseServerConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := security.NewRuntime(cfg.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := runtime.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	bolt, _ := storage.NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	defer bolt.Close()
	versioned, _ := storage.NewLocalVersionedStore(bolt)
	manager, err := NewRuntimeConfigManager(context.Background(), versioned, runtime, cfg.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	issued, err := manager.IssueCrossAppToken("app-a", "app-b", "/api/b/jobs", "post", now)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Version != 1 || issued.ExpiresAt != now.Add(5*time.Minute).Unix() {
		t.Fatalf("unexpected issued token metadata: %#v", issued)
	}
	valid, err := authz.NewTokenManager("test-control-plane-secret").Validate(issued.Value, "app-a", "app-b", "/api/b/jobs", "POST")
	if err != nil || !valid {
		t.Fatalf("issued token does not validate: valid=%t err=%v", valid, err)
	}
	if _, err := manager.IssueCrossAppToken("app-a", "app-b", "/not-allowed", "POST", now); err == nil {
		t.Fatal("expected unmatched token request to be rejected")
	}
}
