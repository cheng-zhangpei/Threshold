package controlplane

import (
	"context"
	"fmt"

	"Threshold/pkg/storage"
)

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
	if v.Version == m.current.Version && string(v.Value) == string(m.current.Value) {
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
	m.meta = meta
	return nil
}
