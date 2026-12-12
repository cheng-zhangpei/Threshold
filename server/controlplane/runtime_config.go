// Package controlplane owns versioned, administrator-authored configuration
// resources. The manager commits through a local VersionedStore in standalone
// mode or a Node/Raft callback in cluster mode; Cluster owns materialization.
package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"Threshold/pkg/config"
	"Threshold/pkg/storage"
	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/upstream"

	"gopkg.in/yaml.v3"
)

const MaxRuntimeConfigBytes = 1 << 20

var runtimeConfigKey = []byte("security_runtime/current")

// RuntimeConfigSnapshot is safe to expose through the management API. The
// original YAML is deliberately omitted because it can contain token secrets
// and external Runtime credentials.
type RuntimeConfigSnapshot struct {
	Version   uint64
	SHA256    string
	AppliedAt int64
}

type CrossAppToken struct {
	Value     string
	ExpiresAt int64
	Version   uint64
}

type persistedRuntimeConfig struct {
	ConfigYAML []byte `json:"config_yaml"`
	SHA256     string `json:"sha256"`
	AppliedAt  int64  `json:"applied_at"`
}

// RuntimeConfigManager serializes validation, Runtime publication and CAS
// persistence. A successful Apply means both the live Runtime and the durable
// applied snapshot refer to the returned version.
type RuntimeConfigManager struct {
	mu            sync.Mutex
	store         storage.VersionedStore
	runtime       security.Runtime
	current       storage.VersionedValue
	meta          persistedRuntimeConfig
	commit        func(context.Context, uint64, []byte) (storage.VersionedValue, error)
	receipt       func(string) (RuntimeConfigSnapshot, bool, error)
	authoritative bool
}

// NewRuntimeConfigManager restores a previously applied configuration. On a
// fresh database it seeds version 1 from the process startup configuration.
// Restore failures are fatal to construction so a restart never silently runs
// a different policy than the durable control-plane version.
func NewRuntimeConfigManager(ctx context.Context, store storage.VersionedStore, runtime security.Runtime, bootstrap config.SecurityRuntimeConfig) (*RuntimeConfigManager, error) {
	if store == nil {
		return nil, fmt.Errorf("runtime config manager: versioned store is nil")
	}
	if runtime == nil {
		return nil, fmt.Errorf("runtime config manager: security runtime is nil")
	}
	m := &RuntimeConfigManager{store: store, runtime: runtime}
	stored, err := store.GetVersioned(ctx, storage.BucketControlPlane, runtimeConfigKey)
	if err != nil {
		return nil, fmt.Errorf("load runtime config: %w", err)
	}
	if stored.Version != 0 {
		meta, runtimeCfg, err := decodeRuntimeConfig(stored.Value)
		if err != nil {
			return nil, fmt.Errorf("restore runtime config version %d: %w", stored.Version, err)
		}
		if err := runtime.Reload(runtimeCfg); err != nil {
			return nil, fmt.Errorf("restore runtime config version %d: %w", stored.Version, err)
		}
		m.current, m.meta = stored, meta
		return m, nil
	}

	raw, err := marshalRuntimeConfig(bootstrap)
	if err != nil {
		return nil, fmt.Errorf("marshal bootstrap runtime config: %w", err)
	}
	meta := newPersistedRuntimeConfig(raw, time.Now())
	encoded, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("encode bootstrap runtime config: %w", err)
	}
	created, err := store.CompareAndSwap(ctx, storage.BucketControlPlane, runtimeConfigKey, 0, encoded)
	if errors.Is(err, storage.ErrVersionConflict) {
		// Another local initializer won the race. Re-enter through the restore
		// path rather than replacing its committed policy.
		return NewRuntimeConfigManager(ctx, store, runtime, bootstrap)
	}
	if err != nil {
		return nil, fmt.Errorf("persist bootstrap runtime config: %w", err)
	}
	m.current, m.meta = created, meta
	return m, nil
}

// Apply replaces the complete security_runtime section. expectedVersion is
// mandatory optimistic concurrency control: zero is valid only before the
// initial resource exists, which normal server startup already seeds.
func (m *RuntimeConfigManager) Apply(ctx context.Context, expectedVersion uint64, configYAML []byte) (RuntimeConfigSnapshot, error) {
	if len(configYAML) == 0 {
		return RuntimeConfigSnapshot{}, fmt.Errorf("runtime config YAML is empty")
	}
	if len(configYAML) > MaxRuntimeConfigBytes {
		return RuntimeConfigSnapshot{}, fmt.Errorf("runtime config YAML exceeds %d bytes", MaxRuntimeConfigBytes)
	}
	parsed, nextRuntimeCfg, err := parseRuntimeConfigYAML(configYAML)
	if err != nil {
		return RuntimeConfigSnapshot{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	canonical, err := marshalRuntimeConfig(parsed.SecurityRuntime)
	if err != nil {
		return RuntimeConfigSnapshot{}, err
	}
	ctx, prior, done, err := m.retry(ctx, expectedVersion, "apply", canonical)
	if done || err != nil {
		return prior, err
	}
	return m.applyRuntimeConfigLocked(ctx, expectedVersion, parsed.SecurityRuntime, nextRuntimeCfg)
}

// ListApps returns a defensive snapshot of all application routing resources.
func (m *RuntimeConfigManager) ListApps() ([]upstream.AppConfig, RuntimeConfigSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, _, err := parseRuntimeConfigYAML(m.meta.ConfigYAML)
	if err != nil {
		return nil, RuntimeConfigSnapshot{}, fmt.Errorf("decode current runtime config: %w", err)
	}
	apps := make([]upstream.AppConfig, len(cfg.SecurityRuntime.Upstream.Apps))
	for i := range cfg.SecurityRuntime.Upstream.Apps {
		apps[i] = cloneAppConfig(cfg.SecurityRuntime.Upstream.Apps[i])
	}
	return apps, m.snapshotLocked(), nil
}

// GetApp reads one application resource from the currently applied Runtime
// configuration.
func (m *RuntimeConfigManager) GetApp(id string) (upstream.AppConfig, RuntimeConfigSnapshot, bool, error) {
	apps, snapshot, err := m.ListApps()
	if err != nil {
		return upstream.AppConfig{}, RuntimeConfigSnapshot{}, false, err
	}
	for i := range apps {
		if apps[i].ID == id {
			return apps[i], snapshot, true, nil
		}
	}
	return upstream.AppConfig{}, snapshot, false, nil
}

// UpsertApp creates or replaces one App resource and atomically republishes a
// complete Runtime generation. The revision is global to the Raft-group
// posture; it is not an API schema version.
func (m *RuntimeConfigManager) UpsertApp(ctx context.Context, expectedVersion uint64, app upstream.AppConfig) (RuntimeConfigSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, prior, done, err := m.retry(ctx, expectedVersion, "upsert", app)
	if done || err != nil {
		return prior, err
	}
	cfg, _, err := parseRuntimeConfigYAML(m.meta.ConfigYAML)
	if err != nil {
		return RuntimeConfigSnapshot{}, fmt.Errorf("decode current runtime config: %w", err)
	}
	replaced := false
	for i := range cfg.SecurityRuntime.Upstream.Apps {
		if cfg.SecurityRuntime.Upstream.Apps[i].ID == app.ID {
			cfg.SecurityRuntime.Upstream.Apps[i] = cloneAppConfig(app)
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.SecurityRuntime.Upstream.Apps = append(cfg.SecurityRuntime.Upstream.Apps, cloneAppConfig(app))
	}
	sort.Slice(cfg.SecurityRuntime.Upstream.Apps, func(i, j int) bool {
		return cfg.SecurityRuntime.Upstream.Apps[i].ID < cfg.SecurityRuntime.Upstream.Apps[j].ID
	})
	return m.applyRuntimeConfigLocked(ctx, expectedVersion, cfg.SecurityRuntime, cfg.SecurityRuntime.ToSecurityRuntimeConfig())
}

// DeleteApp removes one App only when no policy or RuntimePlugin still refers
// to it. Pool overrides owned by the deleted App are removed in the same
// generation.
func (m *RuntimeConfigManager) DeleteApp(ctx context.Context, expectedVersion uint64, id string) (RuntimeConfigSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, prior, done, err := m.retry(ctx, expectedVersion, "delete", id)
	if done || err != nil {
		return prior, err
	}
	cfg, _, err := parseRuntimeConfigYAML(m.meta.ConfigYAML)
	if err != nil {
		return RuntimeConfigSnapshot{}, fmt.Errorf("decode current runtime config: %w", err)
	}
	if err := validateAppDeleteReferences(&cfg.SecurityRuntime, id); err != nil {
		return RuntimeConfigSnapshot{}, err
	}
	apps := cfg.SecurityRuntime.Upstream.Apps[:0]
	found := false
	for _, app := range cfg.SecurityRuntime.Upstream.Apps {
		if app.ID == id {
			found = true
			continue
		}
		apps = append(apps, app)
	}
	if !found {
		return RuntimeConfigSnapshot{}, fmt.Errorf("app %q not found", id)
	}
	cfg.SecurityRuntime.Upstream.Apps = apps
	poolApps := cfg.SecurityRuntime.PoolManager.Apps[:0]
	for _, pool := range cfg.SecurityRuntime.PoolManager.Apps {
		if pool.AppID != id {
			poolApps = append(poolApps, pool)
		}
	}
	cfg.SecurityRuntime.PoolManager.Apps = poolApps
	return m.applyRuntimeConfigLocked(ctx, expectedVersion, cfg.SecurityRuntime, cfg.SecurityRuntime.ToSecurityRuntimeConfig())
}

// IssueCrossAppToken signs a short-lived token only for an existing whitelist
// rule that explicitly requires a token. TTL is owned by the rule rather than
// chosen by the caller.
func (m *RuntimeConfigManager) IssueCrossAppToken(from, to, path, method string, now time.Time) (CrossAppToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" || strings.TrimSpace(path) == "" || strings.TrimSpace(method) == "" {
		return CrossAppToken{}, fmt.Errorf("from, to, path and method are required")
	}
	cfg, _, err := parseRuntimeConfigYAML(m.meta.ConfigYAML)
	if err != nil {
		return CrossAppToken{}, fmt.Errorf("decode current runtime config: %w", err)
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	var ttlText string
	for _, rule := range cfg.SecurityRuntime.CrossApp.Whitelist {
		if rule.From != from || rule.To != to || (rule.Method != "" && strings.ToUpper(rule.Method) != method) {
			continue
		}
		for _, pattern := range rule.Paths {
			if matchControlPlanePath(path, pattern) {
				ttlText = rule.TokenTTL
				break
			}
		}
		if ttlText != "" {
			break
		}
	}
	if ttlText == "" {
		return CrossAppToken{}, fmt.Errorf("no token-protected cross-app rule matches %s -> %s %s %s", from, to, method, path)
	}
	ttl, err := time.ParseDuration(ttlText)
	if err != nil || ttl <= 0 {
		return CrossAppToken{}, fmt.Errorf("cross-app rule has invalid token_ttl %q", ttlText)
	}
	if cfg.SecurityRuntime.CrossApp.TokenSecret == "" {
		return CrossAppToken{}, fmt.Errorf("cross-app token secret is not configured")
	}
	expiresAt := now.Add(ttl).Unix()
	value, err := authz.NewTokenManager(cfg.SecurityRuntime.CrossApp.TokenSecret).Issue(authz.CrossAppClaims{
		From: from, To: to, Path: path, Method: method, IssuedAt: now.Unix(), ExpiresAt: expiresAt,
	})
	if err != nil {
		return CrossAppToken{}, err
	}
	return CrossAppToken{Value: value, ExpiresAt: expiresAt, Version: m.current.Version}, nil
}

func (m *RuntimeConfigManager) applyRuntimeConfigLocked(ctx context.Context, expectedVersion uint64, next config.SecurityRuntimeConfig, nextRuntimeCfg security.RuntimeConfig) (RuntimeConfigSnapshot, error) {
	if expectedVersion != m.current.Version {
		return RuntimeConfigSnapshot{}, fmt.Errorf("%w: expected=%d actual=%d", storage.ErrVersionConflict, expectedVersion, m.current.Version)
	}
	// Persist only the resource owned by this manager. Unrelated server fields
	// in a submitted full document must not accidentally become replicated.
	canonicalYAML, err := marshalRuntimeConfig(next)
	if err != nil {
		return RuntimeConfigSnapshot{}, fmt.Errorf("canonicalize runtime config: %w", err)
	}
	_, previousRuntimeCfg, err := decodeRuntimeConfig(m.current.Value)
	if err != nil {
		return RuntimeConfigSnapshot{}, fmt.Errorf("decode current runtime config: %w", err)
	}
	if m.commit != nil {
		if err := security.ValidateRuntimeConfig(nextRuntimeCfg); err != nil {
			return RuntimeConfigSnapshot{}, err
		}
		// Prepare once, commit first, then publish locally. Followers publish the
		// identical committed bytes through InstallCommitted, never re-propose.
		meta := newPersistedRuntimeConfig(canonicalYAML, time.Now())
		encoded, err := json.Marshal(meta)
		if err != nil {
			return RuntimeConfigSnapshot{}, err
		}
		committed, err := m.commit(ctx, expectedVersion, encoded)
		if err != nil {
			return RuntimeConfigSnapshot{}, err
		}
		if err := m.installLocked(ctx, committed); err != nil {
			return RuntimeConfigSnapshot{}, fmt.Errorf("committed but local runtime apply failed: %w", err)
		}
		return m.snapshotLocked(), nil
	}
	if err := m.runtime.Reload(nextRuntimeCfg); err != nil {
		return RuntimeConfigSnapshot{}, err
	}

	meta := newPersistedRuntimeConfig(canonicalYAML, time.Now())
	encoded, err := json.Marshal(meta)
	var committed storage.VersionedValue
	if err == nil {
		committed, err = m.store.CompareAndSwap(ctx, storage.BucketControlPlane, runtimeConfigKey, expectedVersion, encoded)
	}
	if err != nil {
		// Runtime publication precedes the local durable commit. Restore the
		// prior generation on any commit failure so callers never observe a
		// failed request as an accepted policy change.
		if rollbackErr := m.runtime.Reload(previousRuntimeCfg); rollbackErr != nil {
			return RuntimeConfigSnapshot{}, fmt.Errorf("persist runtime config: %v; rollback failed: %w", err, rollbackErr)
		}
		return RuntimeConfigSnapshot{}, fmt.Errorf("persist runtime config: %w", err)
	}
	m.current = committed
	m.meta = meta
	return m.snapshotLocked(), nil
}

func validateAppDeleteReferences(cfg *config.SecurityRuntimeConfig, id string) error {
	for _, rule := range cfg.CrossApp.Whitelist {
		if rule.From == id || rule.To == id {
			return fmt.Errorf("app %q is referenced by cross-app policy %s -> %s", id, rule.From, rule.To)
		}
	}
	for _, filter := range cfg.FieldFilter {
		if filter.App == id {
			return fmt.Errorf("app %q is referenced by a field-filter policy", id)
		}
	}
	for _, plugin := range cfg.RuntimePlugins.Plugins {
		if plugin.Scope.AppID == id {
			return fmt.Errorf("app %q is referenced by runtime plugin %q", id, plugin.Name)
		}
	}
	// 与插件引用保持相同规则：先显式移除解析器绑定，再删除 App，
	// 避免留下再次启用时失效的声明。
	for _, parser := range cfg.SemanticParsers.Parsers {
		if parser.AppID == id {
			return fmt.Errorf("app %q is referenced by semantic parser %q", id, parser.Name)
		}
	}
	if policy := cfg.SemanticParsers.Identity; policy != nil {
		for _, binding := range policy.Bindings {
			if binding.AppID == id {
				return fmt.Errorf("app %q is referenced by semantic identity binding", id)
			}
		}
	}
	return nil
}

func cloneAppConfig(app upstream.AppConfig) upstream.AppConfig {
	cloned := app
	cloned.Domains = append([]string(nil), app.Domains...)
	cloned.Paths = append([]string(nil), app.Paths...)
	cloned.Backends = append([]string(nil), app.Backends...)
	if app.Pool != nil {
		pool := *app.Pool
		cloned.Pool = &pool
	}
	return cloned
}

func matchControlPlanePath(candidate, pattern string) bool {
	if pattern == "*" || candidate == pattern {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		return strings.HasPrefix(candidate, strings.TrimSuffix(pattern, "*"))
	}
	return false
}

func (m *RuntimeConfigManager) Snapshot() RuntimeConfigSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

func (m *RuntimeConfigManager) snapshotLocked() RuntimeConfigSnapshot {
	return RuntimeConfigSnapshot{Version: m.current.Version, SHA256: m.meta.SHA256, AppliedAt: m.meta.AppliedAt}
}

func newPersistedRuntimeConfig(raw []byte, now time.Time) persistedRuntimeConfig {
	sum := sha256.Sum256(raw)
	return persistedRuntimeConfig{
		ConfigYAML: append([]byte(nil), raw...),
		SHA256:     hex.EncodeToString(sum[:]),
		AppliedAt:  now.UnixMilli(),
	}
}

func decodeRuntimeConfig(raw []byte) (persistedRuntimeConfig, security.RuntimeConfig, error) {
	var meta persistedRuntimeConfig
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, security.RuntimeConfig{}, fmt.Errorf("decode persisted document: %w", err)
	}
	if meta.SHA256 == "" || meta.SHA256 != newPersistedRuntimeConfig(meta.ConfigYAML, time.UnixMilli(meta.AppliedAt)).SHA256 {
		return meta, security.RuntimeConfig{}, fmt.Errorf("persisted runtime config digest mismatch")
	}
	_, runtimeCfg, err := parseRuntimeConfigYAML(meta.ConfigYAML)
	return meta, runtimeCfg, err
}

func parseRuntimeConfigYAML(raw []byte) (*config.ServerConfig, security.RuntimeConfig, error) {
	cfg, err := config.ParseServerConfig(raw)
	if err != nil {
		return nil, security.RuntimeConfig{}, fmt.Errorf("parse server config: %w", err)
	}
	if !cfg.SecurityRuntime.Enabled {
		return nil, security.RuntimeConfig{}, fmt.Errorf("dynamic disabling of security_runtime is not supported")
	}
	return cfg, cfg.SecurityRuntime.ToSecurityRuntimeConfig(), nil
}

func marshalRuntimeConfig(runtimeCfg config.SecurityRuntimeConfig) ([]byte, error) {
	document := struct {
		SecurityRuntime config.SecurityRuntimeConfig `yaml:"security_runtime"`
	}{SecurityRuntime: runtimeCfg}
	return yaml.Marshal(document)
}
