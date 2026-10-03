package config

import (
	"os"
	"path/filepath"
	"testing"

	"Threshold/server/security/sidecar"
)

func TestLoadServerConfigHonorsRouterAndDispatchEnabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte(`
router:
  enabled: false
dispatch:
  enabled: false
`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Router.Enabled {
		t.Fatal("router.enabled=false was ignored")
	}
	if cfg.Dispatch.Enabled {
		t.Fatal("dispatch.enabled=false was ignored")
	}
}

func TestPortraitEngineSelection(t *testing.T) {
	cfg, err := ParseServerConfig([]byte("portrait:\n  enable: true\n  engine: legacy\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Portrait.Engine != "legacy" {
		t.Fatalf("portrait engine=%q, want legacy", cfg.Portrait.Engine)
	}
	if _, err := ParseServerConfig([]byte("portrait:\n  enable: true\n  engine: unknown\n")); err == nil {
		t.Fatal("unknown portrait engine was accepted")
	}
}

func TestPortraitProductionBudgetsAndAlgorithmYAML(t *testing.T) {
	for _, yaml := range []string{"portrait:\n  queue_size: 0\n", "portrait:\n  window_seconds: 0\n", "portrait:\n  block_ttl_seconds: -1\n", "portrait:\n  max_subjects: 0\n", "portrait:\n  max_window_events: 0\n", "portrait:\n  history_limit: 51\n", "portrait:\n  algorithm:\n    delete_threshold: -1\n", "portrait:\n  algorithm:\n    decision:\n      alert_threshold: 0.1\n"} {
		if _, err := ParseServerConfig([]byte(yaml)); err == nil {
			t.Fatalf("invalid portrait policy accepted: %s", yaml)
		}
	}
	cfg, err := ParseServerConfig([]byte("portrait:\n  algorithm:\n    delete_threshold: 20\n    factors:\n      - name: off_hours\n        weight: 0.8\n        enable: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Portrait.Algorithm.DeleteThreshold != 20 || cfg.Portrait.Algorithm.Factors[0].Weight != 0.8 {
		t.Fatal("algorithm YAML not applied")
	}
}

func TestLoadServerConfigRegistersSidecarPipeline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte(`
security_runtime:
  enabled: true
  sidecar_pipeline:
    enabled: true
    fail_closed: true
    sidecars:
      - name: sage-payments
        type: grpc
        endpoint: 127.0.0.1:50061
        stage: transactional
        enabled: true
        timeout_ms: 50
`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	pipeline := cfg.SecurityRuntime.Sidecars
	if !pipeline.Enabled || !pipeline.FailClosed || len(pipeline.Sidecars) != 1 {
		t.Fatalf("sidecar pipeline was not decoded: %#v", pipeline)
	}
	registered := pipeline.Sidecars[0]
	if registered.Name != "sage-payments" || registered.Stage != sidecar.StageTransactional {
		t.Fatalf("unexpected sidecar spec: %#v", registered)
	}
}

func TestDefaultDistributedConfigIsSingleRegionCompatible(t *testing.T) {
	cfg := DefaultServerConfig().Distributed
	if cfg.Enabled || cfg.Sharding.Mode != "legacy" || cfg.Sharding.Hash != "fnv1a64" || cfg.Sharding.SlotCount != 16384 {
		t.Fatalf("unexpected distributed defaults: %+v", cfg)
	}
	if err := ValidateDistributedConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestDistributedConfigRequiresStableNodeIDWhenEnabled(t *testing.T) {
	cfg := DefaultServerConfig().Distributed
	cfg.Enabled = true
	if err := ValidateDistributedConfig(cfg); err == nil {
		t.Fatal("enabled distributed config accepted an empty node_id")
	}
	cfg.NodeID = "node-1"
	if err := ValidateDistributedConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestDistributedConfigRejectsUnimplementedOrUnstableContract(t *testing.T) {
	base := DefaultServerConfig().Distributed
	tests := []DistributedConfig{base, base, base}
	tests[0].Sharding.Mode = "static"
	tests[1].Sharding.Hash = "maphash"
	tests[2].Sharding.SlotCount = 1024
	for _, cfg := range tests {
		if err := ValidateDistributedConfig(cfg); err == nil {
			t.Fatalf("invalid distributed config accepted: %+v", cfg)
		}
	}
}

func TestRaftConfigurationRequiresExplicitStableIdentityAndTLS(t *testing.T) {
	base := DefaultServerConfig().Distributed
	base.Enabled = true
	base.NodeID = "threshold-0"
	base.DataDir = "./data/raft"
	base.Raft = RaftConfig{Enabled: true, ID: 1, GroupID: "production", Listen: "0.0.0.0:7001", HealthListen: "0.0.0.0:7002", Peers: map[uint64]string{1: "threshold-0.threshold-peer:7001", 2: "threshold-1.threshold-peer:7001", 3: "threshold-2.threshold-peer:7001"}, SecretEnv: "THRESHOLD_RAFT_SECRET", TickMS: 100, CertFile: "peer.crt", KeyFile: "peer.key", CAFile: "ca.crt"}
	if err := ValidateDistributedConfig(base); err != nil {
		t.Fatal("bind and advertised addresses should differ on Kubernetes:", err)
	}
	for _, kind := range []string{"disabled-parent", "missing-id", "missing-node", "missing-group", "missing-data", "missing-secret", "missing-self", "tick", "tls"} {
		t.Run(kind, func(t *testing.T) {
			cfg := base
			switch kind {
			case "disabled-parent":
				cfg.Enabled = false
			case "missing-id":
				cfg.Raft.ID = 0
			case "missing-node":
				cfg.NodeID = ""
			case "missing-group":
				cfg.Raft.GroupID = ""
			case "missing-data":
				cfg.DataDir = ""
			case "missing-secret":
				cfg.Raft.SecretEnv = ""
			case "missing-self":
				cfg.Raft.Peers = map[uint64]string{2: "threshold-1:7001"}
			case "tick":
				cfg.Raft.TickMS = 1
			case "tls":
				cfg.Raft.CAFile = ""
			}
			if err := ValidateDistributedConfig(cfg); err == nil {
				t.Fatal("unsafe raft config accepted")
			}
		})
	}
}

func TestRaftExampleParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "server_raft.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseServerConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Distributed.Raft.Enabled || cfg.Distributed.Raft.HealthListen != "0.0.0.0:7002" || cfg.Distributed.Raft.PeerTimeoutMS != 5000 || !cfg.GRPC.DynamicKey.Enabled || !cfg.DirectConnect.DynamicKey.Enabled {
		t.Fatal("raft example does not apply expected fields")
	}
}
