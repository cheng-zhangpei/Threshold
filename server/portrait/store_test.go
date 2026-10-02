package portrait

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"Threshold/pkg/storage"
	"Threshold/pkg/types"
)

func newPortraitTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return NewStoreWithHistoryLimit(store, 10)
}

func TestRecordConnectionKeepsConcurrentTimestampSummariesAndExactWrites(t *testing.T) {
	store := newPortraitTestStore(t)
	connectedAt := time.Now()
	contexts := []*types.ConnectionContext{
		{ConnectionID: "conn-a", UserID: "user", DeviceUUID: "device-a", ConnectedAt: connectedAt},
		{ConnectionID: "conn-b", UserID: "user", DeviceUUID: "device-b", ConnectedAt: connectedAt},
	}
	contexts[0].RecordEvent("DELETE /objects/1")
	contexts[0].RecordEvent("DELETE /objects/2")
	contexts[0].RecordEvent("GET /objects")
	contexts[1].RecordEvent("HEAD /objects/1")
	contexts[1].RecordEvent("OPTIONS /objects")

	var wg sync.WaitGroup
	for _, ctx := range contexts {
		wg.Add(1)
		go func(connection *types.ConnectionContext) {
			defer wg.Done()
			if _, err := store.RecordConnection(connection); err != nil {
				t.Errorf("RecordConnection: %v", err)
			}
		}(ctx)
	}
	wg.Wait()

	history := store.GetHistory("user", 10)
	if len(history) != 2 {
		t.Fatalf("history length=%d, want 2; equal timestamps must not overwrite", len(history))
	}
	profile := store.GetProfile("user")
	if profile.TotalConnections != 2 || profile.TotalEvents != 5 || profile.TotalWriteOps != 2 {
		t.Fatalf("unexpected aggregate profile: %#v", profile)
	}
}
