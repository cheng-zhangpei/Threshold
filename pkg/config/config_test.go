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

func TestLoadServerConfigParsesSAGEDomainBindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte(`
security_runtime:
  sage_domains:
    enabled: true
    domains:
      - id: support
        enabled: true
        sidecar: sage
        manifest: support.yaml
        domain_version: v1
        scope:
          app_id: support
          path_prefix: /v1/support
        invocations:
          - method: POST
            path: /v1/support/{ticket_id}/send
            agent: ops
            tool: send_slack
            params:
              ticket_id: path.ticket_id
              channel: body.channel
`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	domains := cfg.SecurityRuntime.SAGEDomains
	if !domains.Enabled || len(domains.Domains) != 1 || domains.Domains[0].Invocations[0].Tool != "send_slack" {
		t.Fatalf("SAGE domain bindings were not decoded: %#v", domains)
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
