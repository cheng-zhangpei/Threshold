package config

import (
	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"fmt"
)

// SecurityRuntimeConfig security runtime 完整配置
type SecurityRuntimeConfig struct {
	Enabled         bool                       `yaml:"enabled"`
	ClusterSecurity ClusterSecurityConfig      `yaml:"cluster_security"`
	Upstream        upstream.UpstreamConfig    `yaml:"upstream"`
	PoolManager     upstream.PoolManagerConfig `yaml:"pool_manager"`
	Identity        IdentityConfig             `yaml:"identity"`
	CrossApp        CrossAppConfig             `yaml:"cross_app"`
	FieldFilter     []FieldFilterConfig        `yaml:"field_filter"`
	Sidecars        sidecar.Config             `yaml:"sidecar_pipeline"`
	RuntimePlugins  runtimeplugin.Config       `yaml:"runtime_plugins"`
	SemanticParsers semantic.Config            `yaml:"semantic_parsers"`
}

const (
	ClusterSecurityStrict  = "strict"
	ClusterSecurityRelaxed = "relaxed"
)

// ClusterSecurityConfig is part of the shared Runtime posture, not membership
// or per-Pod transport configuration. Empty mode preserves strict defaults.
type ClusterSecurityConfig struct {
	Mode string `yaml:"mode"`
}

func (c ClusterSecurityConfig) EffectiveMode() string {
	if c.Mode == "" {
		return ClusterSecurityStrict
	}
	return c.Mode
}

func (c ClusterSecurityConfig) Validate() error {
	switch c.EffectiveMode() {
	case ClusterSecurityStrict, ClusterSecurityRelaxed:
		return nil
	default:
		return fmt.Errorf("cluster_security.mode must be strict or relaxed, got %q", c.Mode)
	}
}

type IdentityConfig struct {
	Header string `yaml:"header"` // 注入的 Header 名（默认 "X-App-ID"）
}

type CrossAppConfig struct {
	DefaultPolicy string               `yaml:"default_policy"`
	Whitelist     []CrossAppRuleConfig `yaml:"whitelist"`
	TokenSecret   string               `yaml:"token_secret"`
}

type CrossAppRuleConfig struct {
	From     string   `yaml:"from"`
	To       string   `yaml:"to"`
	Paths    []string `yaml:"paths"`
	Method   string   `yaml:"method"`
	TokenTTL string   `yaml:"token_ttl"`
}

type FieldFilterConfig struct {
	App          string   `yaml:"app"`
	StripHeaders []string `yaml:"strip_headers"`
	StripCookies []string `yaml:"strip_cookies"`
	CookieDomain string   `yaml:"cookie_domain"`
}

// ToSecurityRuntimeConfig 转换为 security.RuntimeConfig
func (c *SecurityRuntimeConfig) ToSecurityRuntimeConfig() security.RuntimeConfig {
	return security.RuntimeConfig{
		Upstream:    &c.Upstream,
		PoolManager: &c.PoolManager,
		Identity:    &identity.Config{Header: c.Identity.Header},
		Authz: &authz.AuthzConfig{
			DefaultPolicy: c.CrossApp.DefaultPolicy,
			Whitelist:     c.CrossApp.toCrossAppRules(),
			TokenSecret:   c.CrossApp.TokenSecret,
		},
		Filter: &filter.FilterConfig{
			Apps: c.toFilterApps(),
		},
		Sidecars:        &c.Sidecars,
		RuntimePlugins:  &c.RuntimePlugins,
		SemanticParsers: &c.SemanticParsers,
	}
}

func (c *CrossAppConfig) toCrossAppRules() []authz.CrossAppRule {
	rules := make([]authz.CrossAppRule, len(c.Whitelist))
	for i, r := range c.Whitelist {
		rules[i] = authz.CrossAppRule{
			From:     r.From,
			To:       r.To,
			Paths:    r.Paths,
			Method:   r.Method,
			TokenTTL: r.TokenTTL,
		}
	}
	return rules
}

func (c *SecurityRuntimeConfig) toFilterApps() []filter.AppFilterConfig {
	apps := make([]filter.AppFilterConfig, len(c.FieldFilter))
	for i, f := range c.FieldFilter {
		apps[i] = filter.AppFilterConfig{
			App:          f.App,
			StripHeaders: f.StripHeaders,
			StripCookies: f.StripCookies,
			CookieDomain: f.CookieDomain,
		}
	}
	return apps
}
