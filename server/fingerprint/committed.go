package fingerprint

import (
	"encoding/json"
	"fmt"

	"Threshold/pkg/storage"
	"Threshold/pkg/types"
)

// ReplaceCommitted is the cluster-only materializer. It writes the full
// committed device set directly, never creates a second independent WAL fact.
// The in-memory tree is published only after the durable transaction succeeds.
func (t *Tree) ReplaceCommitted(devices []types.DeviceFingerprint) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	fresh := &Tree{root: newNode(), uuidMap: map[string]types.DeviceFingerprint{}}
	values := map[string][]byte{}
	for _, device := range devices {
		if device.UUID == nil || *device.UUID == "" {
			return fmt.Errorf("committed fingerprint UUID is empty")
		}
		device = cloneFingerprint(device)
		raw, err := json.Marshal(fpToRecord(device))
		if err != nil {
			return err
		}
		values[string(recordKey(device))] = raw
		fresh.registerInMemory(device)
	}
	if err := t.store.Update(func(tx storage.Tx) error {
		keys, _, err := tx.PrefixScan(storage.BucketFingerprints, []byte("fp:"))
		if err != nil {
			return err
		}
		for _, key := range keys {
			if err := tx.Delete(storage.BucketFingerprints, key); err != nil {
				return err
			}
		}
		for key, raw := range values {
			if err := tx.Put(storage.BucketFingerprints, []byte(key), raw); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	t.root = fresh.root
	t.uuidMap = fresh.uuidMap
	return nil
}
func (t *Tree) HasUUID(uuid string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, exists := t.uuidMap[uuid]
	return exists
}
