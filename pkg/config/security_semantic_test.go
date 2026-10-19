package config

import (
	"os"
	"testing"

	"Threshold/server/security"
)

// 随代码交付的示例必须能通过真实配置入口及完整 Runtime 结构校验。
func TestSemanticFrameworkExampleConfig(t *testing.T) {
	raw, err := os.ReadFile("../../config/semantic_parsers.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseServerConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SecurityRuntime.SemanticParsers.Profiles) != 1 || cfg.SecurityRuntime.SemanticParsers.Parsers[0].Profile != "default" {
		t.Fatal("example lost framework configuration")
	}
	if err := security.ValidateRuntimeConfig(cfg.SecurityRuntime.ToSecurityRuntimeConfig()); err != nil {
		t.Fatal(err)
	}
}

func TestAgentProtocolPluginExampleConfig(t *testing.T) {
	raw, err := os.ReadFile("../../config/agent_protocol_plugins.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseServerConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SecurityRuntime.SemanticParsers.Parsers) != 4 || len(cfg.SecurityRuntime.SemanticParsers.Profiles) != 2 {
		t.Fatal("example lost protocol policies")
	}
	if err := security.ValidateRuntimeConfig(cfg.SecurityRuntime.ToSecurityRuntimeConfig()); err != nil {
		t.Fatal(err)
	}
}
