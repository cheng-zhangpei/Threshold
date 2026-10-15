package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

// Config Security Runtime 完整配置
type Config struct {
	Enabled         bool                       `yaml:"enabled"`
	Upstream        upstream.UpstreamConfig    `yaml:"upstream"`
	PoolManager     upstream.PoolManagerConfig `yaml:"pool_manager"`
	Identity        identity.Config            `yaml:"identity"`
	Authz           authz.AuthzConfig          `yaml:"cross_app"`
	Filter          filter.FilterConfig        `yaml:"field_filter"`
	Sidecars        sidecar.Config             `yaml:"sidecar_pipeline"`
	RuntimePlugins  runtimeplugin.Config       `yaml:"runtime_plugins"`
	SemanticParsers semantic.Config            `yaml:"semantic_parsers"`
}

// ToRuntimeConfig 转换为 Runtime 内部使用的配置
func (c *Config) ToRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		Upstream:        &c.Upstream,
		PoolManager:     &c.PoolManager,
		Identity:        &c.Identity,
		Authz:           &c.Authz,
		Filter:          &c.Filter,
		Sidecars:        &c.Sidecars,
		RuntimePlugins:  &c.RuntimePlugins,
		SemanticParsers: &c.SemanticParsers,
	}
}
