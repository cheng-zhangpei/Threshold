package storage

import (
	"context"
	"fmt"
)

// Store storage interface
type Store interface {
	Update(fn func(tx Tx) error) error
	View(fn func(tx Tx) error) error
	Close() error
}

// VersionedValue is the persistence unit used by the control plane. Version
// starts at one; version zero denotes an absent resource.
type VersionedValue struct {
	Version uint64
	Value   []byte
}

// VersionedStore is the narrow storage contract required by replicated
// control-plane resources. CompareAndSwap deliberately mirrors etcd's
// transaction/mod_revision model instead of exposing BoltDB transactions to
// upper layers. The local implementation below uses BoltDB; a future etcd
// implementation can satisfy this interface without changing the control
// plane.
type VersionedStore interface {
	GetVersioned(ctx context.Context, bucket string, key []byte) (VersionedValue, error)
	CompareAndSwap(ctx context.Context, bucket string, key []byte, expectedVersion uint64, value []byte) (VersionedValue, error)
}

type Tx interface {
	Get(bucket string, key []byte) ([]byte, error)
	Put(bucket string, key, value []byte) error
	Delete(bucket string, key []byte) error
	Exist(bucket string, key []byte) (bool, error)
	PrefixScan(bucket string, prefix []byte) ([][]byte, [][]byte, error)
	ForEach(bucket string, fn func(k, v []byte) error) error
	Commit() error
	Rollback() error
}

const (
	BucketFingerprints  = "fingerprints"
	BucketPortraits     = "portraits"
	BucketProfiles      = "profiles"
	BucketBlacklist     = "blacklist"
	BucketWAL           = "wal"
	BucketSeq           = "seq"
	BucketDispatchTasks = "dispatch_tasks"
	BucketAdminTokens   = "admin_tokens"
	BucketAdminCreds    = "admin_credentials"
	BucketControlPlane  = "control_plane"
)

var (
	ErrKeyNotFound     = fmt.Errorf("key not found")
	ErrTxNotStarted    = fmt.Errorf("transaction not started")
	ErrTxCommitted     = fmt.Errorf("transaction already committed")
	ErrVersionConflict = fmt.Errorf("version conflict")
)
