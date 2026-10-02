// Package runtimeplugin defines the configuration and gRPC boundary for
// out-of-process Security Runtime plugins.
package runtimeplugin

import (
	"Threshold/server/security/sidecar"
	"fmt"
	"path"
	"sort"
	"strings"
)

const (
	APIVersion              = "threshold.runtime.plugin.v1"
	TransactionalCapability = "transactional_decision_v1"
)

type CommitMode string

const (
	CommitBeforeEffect CommitMode = "before_effect"
	CommitAfterEffect  CommitMode = "after_effect"
)

// Config is the complete, ordered external Runtime plugin chain. The first
// release intentionally rejects fail-open transactional plugins.
type Config struct {
	Enabled    bool   `yaml:"enabled"`
	FailClosed bool   `yaml:"fail_closed"`
	Plugins    []Spec `yaml:"plugins"`
}

// Spec configures one external plugin instance and its trusted local binding.
// ConfigFile is opaque to Threshold and is delivered to Configure unchanged.
type Spec struct {
	Name string `yaml:"name"`
	// Sidecar is the deployment binding that owns endpoint, transport, TLS and
	// timeout. Kind, generation, scope and operations remain Runtime semantics.
	Sidecar      string          `yaml:"sidecar"`
	Kind         string          `yaml:"kind"`
	Enabled      bool            `yaml:"enabled"`
	Endpoint     string          `yaml:"endpoint"`
	Transport    string          `yaml:"transport"`
	TLS          TLSConfig       `yaml:"tls"`
	TimeoutMS    int             `yaml:"timeout_ms"`
	FailClosed   bool            `yaml:"fail_closed"`
	Generation   string          `yaml:"generation"`
	ConfigFile   string          `yaml:"config_file"`
	ConfigFormat string          `yaml:"config_format"`
	CommitMode   CommitMode      `yaml:"commit_mode"`
	Scope        ScopeSpec       `yaml:"scope"`
	Operations   []OperationSpec `yaml:"operations"`
}

type TLSConfig struct {
	CAFile     string `yaml:"ca_file"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	ServerName string `yaml:"server_name"`
}

type ScopeSpec struct {
	AppID      string `yaml:"app_id"`
	PathPrefix string `yaml:"path_prefix"`
}

// OperationSpec maps trusted, protocol-aware request facts to an external
// plugin action. Params supports path.<name>, body.<field> and literal:<text>.
type OperationSpec struct {
	Method    string            `yaml:"method"`
	Path      string            `yaml:"path"`
	Namespace string            `yaml:"namespace"`
	Name      string            `yaml:"name"`
	Params    map[string]string `yaml:"params"`
}

// BindSidecars resolves RuntimePlugin deployment settings from Sidecar
// Pipeline. Security Runtime calls it before manager activation, so an enabled
// production plugin cannot bypass the sidecar lifecycle registry.
//
// Direct NewManager users may still provide a fully resolved Config. That is
// useful for package-level contract tests; it is not the server integration
// path. The returned configuration is copied, keeping a Runtime generation
// immutable after activation.
func BindSidecars(cfg *Config, pipeline *sidecar.Pipeline) (*Config, error) {
	if cfg == nil {
		return nil, nil
	}
	bound := *cfg
	bound.Plugins = append([]Spec(nil), cfg.Plugins...)
	if !bound.Enabled {
		return &bound, nil
	}
	for index := range bound.Plugins {
		plugin := &bound.Plugins[index]
		if !plugin.Enabled {
			continue
		}
		if strings.TrimSpace(plugin.Sidecar) == "" {
			return nil, fmt.Errorf("runtime plugin %q: sidecar is required", plugin.Name)
		}
		registered, status, exists := pipeline.Lookup(plugin.Sidecar)
		if !exists || !status.Enabled {
			return nil, fmt.Errorf("runtime plugin %q: sidecar %q is not registered and enabled", plugin.Name, plugin.Sidecar)
		}
		if registered.Type != "runtime_plugin" {
			return nil, fmt.Errorf("runtime plugin %q: sidecar %q has type %q, want runtime_plugin", plugin.Name, plugin.Sidecar, registered.Type)
		}
		if registered.Stage != sidecar.StageTransactional {
			return nil, fmt.Errorf("runtime plugin %q: sidecar %q has stage %q, want transactional", plugin.Name, plugin.Sidecar, registered.Stage)
		}
		if !status.FailClosed {
			return nil, fmt.Errorf("runtime plugin %q: sidecar %q must be fail_closed", plugin.Name, plugin.Sidecar)
		}
		if plugin.Endpoint != "" && plugin.Endpoint != registered.Endpoint {
			return nil, fmt.Errorf("runtime plugin %q: endpoint conflicts with sidecar %q", plugin.Name, plugin.Sidecar)
		}
		if plugin.TimeoutMS != 0 && plugin.TimeoutMS != registered.TimeoutMS {
			return nil, fmt.Errorf("runtime plugin %q: timeout_ms conflicts with sidecar %q", plugin.Name, plugin.Sidecar)
		}
		plugin.Endpoint = registered.Endpoint
		plugin.TimeoutMS = registered.TimeoutMS
		plugin.Transport = registered.Transport
		plugin.TLS = TLSConfig{CAFile: registered.TLS.CAFile, CertFile: registered.TLS.CertFile,
			KeyFile: registered.TLS.KeyFile, ServerName: registered.TLS.ServerName}
	}
	return &bound, nil
}

func ValidateConfig(cfg *Config, appIDs []string) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if !cfg.FailClosed {
		return fmt.Errorf("runtime_plugins.fail_closed must be true for transactional plugins")
	}
	apps := make(map[string]struct{}, len(appIDs))
	for _, appID := range appIDs {
		apps[appID] = struct{}{}
	}
	seenNames := map[string]struct{}{}
	type scope struct{ name, app, prefix string }
	var scopes []scope
	for index := range cfg.Plugins {
		spec := &cfg.Plugins[index]
		if !spec.Enabled {
			continue
		}
		if strings.TrimSpace(spec.Name) == "" {
			return fmt.Errorf("runtime plugin[%d]: name is required", index)
		}
		if _, exists := seenNames[spec.Name]; exists {
			return fmt.Errorf("runtime plugin[%d]: duplicate name %q", index, spec.Name)
		}
		seenNames[spec.Name] = struct{}{}
		if strings.TrimSpace(spec.Kind) == "" {
			return fmt.Errorf("runtime plugin %q: kind is required", spec.Name)
		}
		if strings.TrimSpace(spec.Endpoint) == "" {
			return fmt.Errorf("runtime plugin %q: endpoint is required", spec.Name)
		}
		if spec.Transport != "insecure" && spec.Transport != "tls" {
			return fmt.Errorf("runtime plugin %q: transport must be insecure or tls", spec.Name)
		}
		if spec.Transport == "tls" && strings.TrimSpace(spec.TLS.CAFile) == "" {
			return fmt.Errorf("runtime plugin %q: tls.ca_file is required", spec.Name)
		}
		if (spec.TLS.CertFile == "") != (spec.TLS.KeyFile == "") {
			return fmt.Errorf("runtime plugin %q: tls.cert_file and tls.key_file must be configured together", spec.Name)
		}
		if spec.TimeoutMS < 0 {
			return fmt.Errorf("runtime plugin %q: timeout_ms must not be negative", spec.Name)
		}
		if !spec.FailClosed {
			return fmt.Errorf("runtime plugin %q: fail_closed must be true", spec.Name)
		}
		if strings.TrimSpace(spec.Generation) == "" {
			return fmt.Errorf("runtime plugin %q: generation is required", spec.Name)
		}
		if spec.ConfigFormat == "" {
			spec.ConfigFormat = "yaml"
		}
		if spec.CommitMode == "" {
			spec.CommitMode = CommitBeforeEffect
		}
		if spec.CommitMode != CommitBeforeEffect && spec.CommitMode != CommitAfterEffect {
			return fmt.Errorf("runtime plugin %q: unsupported commit_mode %q", spec.Name, spec.CommitMode)
		}
		if _, exists := apps[spec.Scope.AppID]; !exists {
			return fmt.Errorf("runtime plugin %q: scope app_id %q is not configured", spec.Name, spec.Scope.AppID)
		}
		prefix, err := normalizeAbsolutePath(spec.Scope.PathPrefix)
		if err != nil {
			return fmt.Errorf("runtime plugin %q: scope.path_prefix: %w", spec.Name, err)
		}
		spec.Scope.PathPrefix = prefix
		if len(spec.Operations) == 0 {
			return fmt.Errorf("runtime plugin %q: at least one operation is required", spec.Name)
		}
		seenOperations := map[string]struct{}{}
		for operationIndex := range spec.Operations {
			op := &spec.Operations[operationIndex]
			if strings.TrimSpace(op.Method) == "" || strings.TrimSpace(op.Namespace) == "" || strings.TrimSpace(op.Name) == "" {
				return fmt.Errorf("runtime plugin %q operation[%d]: method, namespace and name are required", spec.Name, operationIndex)
			}
			op.Method = strings.ToUpper(op.Method)
			normalized, err := normalizePatternPath(op.Path)
			if err != nil {
				return fmt.Errorf("runtime plugin %q operation[%d]: path: %w", spec.Name, operationIndex, err)
			}
			op.Path = normalized
			if !withinPrefix(patternShape(op.Path), prefix) {
				return fmt.Errorf("runtime plugin %q operation path %q is outside scope %q", spec.Name, op.Path, prefix)
			}
			key := op.Method + "\x00" + patternShape(op.Path)
			if _, exists := seenOperations[key]; exists {
				return fmt.Errorf("runtime plugin %q: duplicate operation %s %s", spec.Name, op.Method, op.Path)
			}
			seenOperations[key] = struct{}{}
			for name, selector := range op.Params {
				if strings.TrimSpace(name) == "" {
					return fmt.Errorf("runtime plugin %q operation %s: empty parameter name", spec.Name, op.Name)
				}
				if !strings.HasPrefix(selector, "body.") && !strings.HasPrefix(selector, "path.") && !strings.HasPrefix(selector, "literal:") {
					return fmt.Errorf("runtime plugin %q operation %s: unsupported selector %q", spec.Name, op.Name, selector)
				}
			}
		}
		scopes = append(scopes, scope{name: spec.Name, app: spec.Scope.AppID, prefix: prefix})
	}
	for left := range scopes {
		for right := left + 1; right < len(scopes); right++ {
			if scopes[left].app == scopes[right].app && (withinPrefix(scopes[left].prefix, scopes[right].prefix) || withinPrefix(scopes[right].prefix, scopes[left].prefix)) {
				return fmt.Errorf("runtime plugins %q and %q have overlapping scopes in app %q", scopes[left].name, scopes[right].name, scopes[left].app)
			}
		}
	}
	return nil
}

func EnabledPluginNames(cfg *Config) []string {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	result := make([]string, 0, len(cfg.Plugins))
	for _, spec := range cfg.Plugins {
		if spec.Enabled {
			result = append(result, spec.Name)
		}
	}
	sort.Strings(result)
	return result
}

func normalizeAbsolutePath(value string) (string, error) {
	if value == "" || !strings.HasPrefix(value, "/") || strings.Contains(value, "?") {
		return "", fmt.Errorf("must be an absolute path without a query string")
	}
	return path.Clean(value), nil
}

func normalizePatternPath(value string) (string, error) {
	normalized, err := normalizeAbsolutePath(value)
	if err != nil {
		return "", err
	}
	seen := map[string]struct{}{}
	for _, part := range splitPath(normalized) {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			name := strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")
			if name == "" || strings.ContainsAny(name, "{}/*") {
				return "", fmt.Errorf("invalid path parameter %q", part)
			}
			if _, exists := seen[name]; exists {
				return "", fmt.Errorf("duplicate path parameter %q", name)
			}
			seen[name] = struct{}{}
			continue
		}
		if strings.ContainsAny(part, "{}*") {
			return "", fmt.Errorf("wildcards and partial parameters are not supported")
		}
	}
	return normalized, nil
}

func patternShape(value string) string {
	parts := splitPath(value)
	for index, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			parts[index] = "{}"
		}
	}
	return "/" + strings.Join(parts, "/")
}

func withinPrefix(candidate, prefix string) bool {
	return candidate == prefix || prefix == "/" || strings.HasPrefix(candidate, strings.TrimSuffix(prefix, "/")+"/")
}

func splitPath(value string) []string {
	if value == "/" {
		return nil
	}
	return strings.Split(strings.Trim(value, "/"), "/")
}
