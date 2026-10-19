// Package semanticpipeline 定义主 Agent 与独立语义微服务的可信边界。
// 所有 hook 均为有序列表，不独占；算法只能看到抽取后的语义文本。
package semanticpipeline

import (
	"encoding/json"
	"fmt"
	"gopkg.in/yaml.v3"
	"net"
	"strconv"
	"strings"
)

const APIVersion = "threshold.agent.semantic.v1"
const CapabilityAnalyze = "analyze"
const CapabilityTransform = "transform"
const CapabilityValidate = "validate"

type Config struct {
	Enabled    bool      `yaml:"enabled" json:"enabled"`
	FailClosed bool      `yaml:"fail_closed" json:"fail_closed"`
	Plugins    []Spec    `yaml:"plugins" json:"plugins"`
	Profiles   []Profile `yaml:"profiles" json:"profiles"`
}

// Spec 是运维侧的不可变插件实例配置；不支持远端动态 Configure。
type Spec struct {
	Name           string          `yaml:"name" json:"name"`
	Endpoint       string          `yaml:"endpoint" json:"endpoint"`
	Transport      string          `yaml:"transport" json:"transport"`
	TLS            TLSConfig       `yaml:"tls" json:"tls"`
	TimeoutMS      int             `yaml:"timeout_ms" json:"timeout_ms"`
	MaxConcurrency int             `yaml:"max_concurrency" json:"max_concurrency"`
	ConfigJSON     json.RawMessage `yaml:"config_json" json:"config_json"`
}

// TLSConfig 独立于 runtimeplugin，避免运行时、语义适配器之间的循环依赖。
type TLSConfig struct {
	CAFile     string `yaml:"ca_file" json:"ca_file"`
	CertFile   string `yaml:"cert_file" json:"cert_file"`
	KeyFile    string `yaml:"key_file" json:"key_file"`
	ServerName string `yaml:"server_name" json:"server_name"`
}
type Profile struct {
	TimeoutMS int      `yaml:"timeout_ms" json:"timeout_ms"`
	Name      string   `yaml:"name" json:"name"`
	Analyze   []string `yaml:"analyze" json:"analyze"`
	Transform []string `yaml:"transform" json:"transform"`
	Validate  []string `yaml:"validate" json:"validate"`
}

// Context 仅由主 Agent 根据认证、授权后的事实生成，不从可变 document 解析。
type Context struct {
	RequestID string `json:"request_id" yaml:"request_id"`
	AppID     string `json:"app_id" yaml:"app_id"`
	DeviceID  string `json:"device_id" yaml:"device_id"`
	Path      string `json:"path" yaml:"path"`
	Direction string `json:"direction" yaml:"direction"`
	Protocol  string `json:"protocol" yaml:"protocol"`
}

// UnmarshalYAML 将 config_json 的 JSON 字符串或 YAML 对象统一为 JSON 字节。
// 未知配置键显式拒绝，避免自定义解码绕过外层 KnownFields 检查。
func (s *Spec) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("semantic plugin must be a mapping")
	}
	copyNode := *node
	copyNode.Content = nil
	var config *yaml.Node
	allowed := map[string]bool{"name": true, "endpoint": true, "transport": true, "tls": true, "timeout_ms": true, "max_concurrency": true, "config_json": true}
	seen := map[string]bool{}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		if !allowed[key] || seen[key] {
			return fmt.Errorf("unknown or duplicate semantic plugin field %q", key)
		}
		seen[key] = true
		if key == "config_json" {
			config = node.Content[i+1]
		} else {
			copyNode.Content = append(copyNode.Content, node.Content[i], node.Content[i+1])
		}
	}
	type plain Spec
	var out plain
	if err := copyNode.Decode(&out); err != nil {
		return err
	}
	if config != nil {
		if config.Kind == yaml.ScalarNode && config.Tag == "!!str" {
			out.ConfigJSON = json.RawMessage(config.Value)
		} else {
			var value any
			if err := config.Decode(&value); err != nil {
				return err
			}
			data, err := json.Marshal(value)
			if err != nil {
				return fmt.Errorf("semantic config_json must be JSON-compatible")
			}
			out.ConfigJSON = data
		}
		if !json.Valid(out.ConfigJSON) {
			return fmt.Errorf("semantic plugin config_json is invalid JSON")
		}
	}
	*s = Spec(out)
	return nil
}

// MarshalYAML 保持 JSON 配置为可读字符串，避免 RawMessage 被输出为整数序列。
func (s Spec) MarshalYAML() (any, error) {
	type plain Spec
	var node yaml.Node
	if err := node.Encode(plain(s)); err != nil {
		return nil, err
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == "config_json" {
			node.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: string(s.ConfigJSON)}
			if len(s.ConfigJSON) == 0 {
				// 未配置参数等同默认对象；null 会被严格插件拒绝，不能让
				// 原本可启动的配置经持久化/恢复后变成另一种含义。
				node.Content[i+1].Value = "{}"
			}
		}
	}
	return &node, nil
}

type Document struct {
	Messages []Message `json:"messages"`
}
type Message struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// CloneConfig 深拷贝所有可变切片，防止热更新或调用方修改已激活代际。
func CloneConfig(cfg Config) Config {
	cfg.Plugins = append([]Spec(nil), cfg.Plugins...)
	for i := range cfg.Plugins {
		cfg.Plugins[i].ConfigJSON = append(json.RawMessage(nil), cfg.Plugins[i].ConfigJSON...)
	}
	cfg.Profiles = append([]Profile(nil), cfg.Profiles...)
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		p.Analyze = append([]string(nil), p.Analyze...)
		p.Transform = append([]string(nil), p.Transform...)
		p.Validate = append([]string(nil), p.Validate...)
	}
	return cfg
}

// ValidateConfig 只检查配置，不建立连接、不读取证书、不修改传入对象。
func ValidateConfig(cfg Config) error {
	if !cfg.Enabled {
		return nil
	}
	if !cfg.FailClosed {
		return fmt.Errorf("semantic pipeline requires fail_closed")
	}
	if len(cfg.Plugins) > 64 || len(cfg.Profiles) > 128 {
		return fmt.Errorf("semantic pipeline exceeds plugin/profile limits")
	}
	names := map[string]bool{}
	for _, s := range cfg.Plugins {
		if strings.TrimSpace(s.Name) == "" || names[s.Name] {
			return fmt.Errorf("semantic plugin name is empty or duplicated")
		}
		names[s.Name] = true
		host, port, err := net.SplitHostPort(s.Endpoint)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || portNumber < 1 || portNumber > 65535 {
			return fmt.Errorf("semantic plugin %q: endpoint must be host:port", s.Name)
		}
		if s.Transport == "insecure" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return fmt.Errorf("semantic plugin %q: insecure requires explicit loopback IP", s.Name)
			}
		} else if s.Transport == "tls" {
			if s.TLS.CAFile == "" {
				return fmt.Errorf("semantic plugin %q: tls.ca_file required", s.Name)
			}
		} else {
			return fmt.Errorf("semantic plugin %q: explicit tls or insecure transport required", s.Name)
		}
		if (s.TLS.CertFile == "") != (s.TLS.KeyFile == "") {
			return fmt.Errorf("semantic plugin %q: certificate and key must be paired", s.Name)
		}
		if s.TimeoutMS < 0 || s.TimeoutMS > 120000 || s.MaxConcurrency < 0 || s.MaxConcurrency > 1024 || len(s.ConfigJSON) > 1<<20 {
			return fmt.Errorf("semantic plugin %q: limits out of range", s.Name)
		}
		if len(s.ConfigJSON) > 0 && !json.Valid(s.ConfigJSON) {
			return fmt.Errorf("semantic plugin %q: invalid config_json", s.Name)
		}
	}
	profiles := map[string]bool{}
	for _, p := range cfg.Profiles {
		if strings.TrimSpace(p.Name) == "" || profiles[p.Name] {
			return fmt.Errorf("semantic profile name is empty or duplicated")
		}
		profiles[p.Name] = true
		if p.TimeoutMS < 0 || p.TimeoutMS > 120000 {
			return fmt.Errorf("semantic profile %q: timeout out of range", p.Name)
		}
		if len(p.Validate) == 0 {
			return fmt.Errorf("semantic profile %q requires at least one validator", p.Name)
		}
		for _, stage := range [][]string{p.Analyze, p.Transform, p.Validate} {
			if len(stage) > 32 {
				return fmt.Errorf("semantic profile %q exceeds stage length limit", p.Name)
			}
			for _, name := range stage {
				if !names[name] {
					return fmt.Errorf("semantic profile %q references unknown plugin %q", p.Name, name)
				}
			}
		}
	}
	return nil
}
