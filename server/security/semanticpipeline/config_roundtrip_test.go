package semanticpipeline

import (
	"encoding/json"
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// 缺省算法配置必须在控制面 canonical YAML 持久化后仍表示默认对象，不能变成
// 插件拒绝的 null。否则首次启动成功、重启恢复失败，很容易被单纯构造测试漏掉。
func TestEmptyAlgorithmConfigSurvivesPersistence(t *testing.T) {
	cfg := testConfig("127.0.0.1:50061")
	cfg.Plugins[0].ConfigJSON = nil
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var restored Config
	if err := yaml.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if string(restored.Plugins[0].ConfigJSON) != "{}" {
		t.Fatal("missing config changed meaning after persistence")
	}
	encoded, err := json.Marshal(restored)
	if err != nil {
		t.Fatal(err)
	}
	var clone Config
	if err := json.Unmarshal(encoded, &clone); err != nil {
		t.Fatal(err)
	}
	if string(clone.Plugins[0].ConfigJSON) != "{}" {
		t.Fatal("JSON replication changed algorithm config")
	}
}

func TestSemanticServiceConfigurationExample(t *testing.T) {
	data, err := os.ReadFile("../../../config/agent_semantic_service.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var wrapper struct {
		Runtime struct {
			Parsers struct {
				External Config `yaml:"external_plugins"`
			} `yaml:"semantic_parsers"`
		} `yaml:"security_runtime"`
	}
	if err := yaml.Unmarshal(data, &wrapper); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfig(wrapper.Runtime.Parsers.External); err != nil {
		t.Fatal(err)
	}
	if len(wrapper.Runtime.Parsers.External.Profiles[0].Transform) != 2 {
		t.Fatal("example lost its composable transform chain")
	}
}
