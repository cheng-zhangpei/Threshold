package storage

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestLocalVersionedStoreCompareAndSwap(t *testing.T) {
	bolt, err := NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	store, err := NewLocalVersionedStore(bolt)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key := []byte("runtime")

	first, err := store.CompareAndSwap(ctx, BucketControlPlane, key, 0, []byte("v1"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Version != 1 || string(first.Value) != "v1" {
		t.Fatalf("unexpected first value: %#v", first)
	}
	if _, err := store.CompareAndSwap(ctx, BucketControlPlane, key, 0, []byte("lost-update")); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected version conflict, got %v", err)
	}
	second, err := store.CompareAndSwap(ctx, BucketControlPlane, key, 1, []byte("v2"))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.GetVersioned(ctx, BucketControlPlane, key)
	if err != nil {
		t.Fatal(err)
	}
	if second.Version != 2 || loaded.Version != 2 || string(loaded.Value) != "v2" {
		t.Fatalf("unexpected second value: written=%#v loaded=%#v", second, loaded)
	}
}

func TestLocalVersionedStoreHonorsCancelledContext(t *testing.T) {
	bolt, err := NewBoltStore(filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bolt.Close()
	store, _ := NewLocalVersionedStore(bolt)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.GetVersioned(ctx, BucketControlPlane, []byte("runtime")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got %v", err)
	}
}
