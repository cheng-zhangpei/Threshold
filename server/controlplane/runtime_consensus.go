package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"Threshold/pkg/storage"
)

type configIntentKey struct{}

// 同一组内，动作、CAS 基线和业务参数相同就是同一意图。时间戳、Token 和
// 本地合并结果不参与标识。先查历史回执，再做 CAS；绝不把重试升级为新写入。
func (m *RuntimeConfigManager) retry(ctx context.Context, version uint64, verb string, input any) (context.Context, RuntimeConfigSnapshot, bool, error) {
	if m.receipt == nil {
		return ctx, RuntimeConfigSnapshot{}, false, nil
	}
	raw, err := json.Marshal([]any{verb, version, input})
	if err != nil {
		return ctx, RuntimeConfigSnapshot{}, false, err
	}
	id := fmt.Sprintf("runtime-%x", sha256.Sum256(raw))
	ctx = context.WithValue(ctx, configIntentKey{}, id)
	old, found, err := m.receipt(id)
	if found && err == nil && m.current.Version < old.Version {
		return ctx, old, true, fmt.Errorf("configuration committed at %d, local publication pending", old.Version)
	}
	return ctx, old, found, err
}

func (m *RuntimeConfigManager) BindConsensus(commit func(context.Context, uint64, []byte) (storage.VersionedValue, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commit = commit
}

func (m *RuntimeConfigManager) CommittedSeed() storage.VersionedValue {
	m.mu.Lock()
	defer m.mu.Unlock()
	return storage.VersionedValue{Version: m.current.Version, Value: append([]byte(nil), m.current.Value...)}
}

func (m *RuntimeConfigManager) InstallCommitted(ctx context.Context, v storage.VersionedValue) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.authoritative && v.Version < m.current.Version {
		return fmt.Errorf("obsolete runtime snapshot %d, published %d", v.Version, m.current.Version)
	}
	if m.authoritative && v.Version == m.current.Version && string(v.Value) != string(m.current.Value) {
		return fmt.Errorf("inconsistent runtime snapshot at version %d", v.Version)
	}
	if v.Version == m.current.Version && string(v.Value) == string(m.current.Value) {
		m.authoritative = true
		return nil
	}
	return m.installLocked(ctx, v)
}

func (m *RuntimeConfigManager) installLocked(ctx context.Context, v storage.VersionedValue) error {
	meta, cfg, err := decodeRuntimeConfig(v.Value)
	if err != nil {
		return err
	}
	// The applied cache is not authoritative. Publish after consensus and mark
	// success only after local persistence; any failure keeps serving gated.
	installer, ok := m.store.(interface {
		InstallVersioned(context.Context, string, []byte, storage.VersionedValue) error
	})
	if !ok {
		return fmt.Errorf("runtime store cannot install committed snapshots")
	}
	if err := m.runtime.Reload(cfg); err != nil {
		return err
	}
	if err := installer.InstallVersioned(ctx, storage.BucketControlPlane, runtimeConfigKey, v); err != nil {
		return err
	}
	m.current = v
	m.authoritative = true
	m.meta = meta
	return nil
}
