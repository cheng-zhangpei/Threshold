package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

type persistedVersionedValue struct {
	Version uint64 `json:"version"`
	Value   []byte `json:"value"`
}

// LocalVersionedStore adapts the existing transactional Store to the
// VersionedStore contract. Compare-and-swap is atomic because the read,
// version check and write happen in one Store.Update transaction.
type LocalVersionedStore struct {
	store Store
}

func NewLocalVersionedStore(store Store) (*LocalVersionedStore, error) {
	if store == nil {
		return nil, fmt.Errorf("versioned store: store is nil")
	}
	return &LocalVersionedStore{store: store}, nil
}

func (s *LocalVersionedStore) GetVersioned(ctx context.Context, bucket string, key []byte) (VersionedValue, error) {
	if err := ctx.Err(); err != nil {
		return VersionedValue{}, err
	}
	var result VersionedValue
	err := s.store.View(func(tx Tx) error {
		raw, err := tx.Get(bucket, key)
		if err != nil {
			return err
		}
		if raw == nil {
			return nil
		}
		return decodeVersionedValue(raw, &result)
	})
	return result, err
}

func (s *LocalVersionedStore) CompareAndSwap(ctx context.Context, bucket string, key []byte, expectedVersion uint64, value []byte) (VersionedValue, error) {
	if err := ctx.Err(); err != nil {
		return VersionedValue{}, err
	}
	var result VersionedValue
	err := s.store.Update(func(tx Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := tx.Get(bucket, key)
		if err != nil {
			return err
		}
		var current VersionedValue
		if raw != nil {
			if err := decodeVersionedValue(raw, &current); err != nil {
				return err
			}
		}
		if current.Version != expectedVersion {
			return fmt.Errorf("%w: expected=%d actual=%d", ErrVersionConflict, expectedVersion, current.Version)
		}
		result = VersionedValue{Version: current.Version + 1, Value: append([]byte(nil), value...)}
		encoded, err := json.Marshal(persistedVersionedValue{Version: result.Version, Value: result.Value})
		if err != nil {
			return fmt.Errorf("encode versioned value: %w", err)
		}
		return tx.Put(bucket, key, encoded)
	})
	return result, err
}

func decodeVersionedValue(raw []byte, dst *VersionedValue) error {
	var stored persistedVersionedValue
	if err := json.Unmarshal(raw, &stored); err != nil {
		return fmt.Errorf("decode versioned value: %w", err)
	}
	if stored.Version == 0 {
		return errors.New("decode versioned value: persisted version is zero")
	}
	dst.Version = stored.Version
	dst.Value = append([]byte(nil), stored.Value...)
	return nil
}

// InstallVersioned materializes an authoritative committed Raft value. Unlike
// CAS this accepts version jumps from snapshots. Only the cluster applier may
// call it; ordinary management writes must still go through consensus.
func (s *LocalVersionedStore) InstallVersioned(ctx context.Context, bucket string, key []byte, v VersionedValue) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v.Version == 0 {
		return fmt.Errorf("cannot install version zero")
	}
	raw, err := json.Marshal(persistedVersionedValue{Version: v.Version, Value: v.Value})
	if err != nil {
		return err
	}
	return s.store.Update(func(tx Tx) error { return tx.Put(bucket, key, raw) })
}
