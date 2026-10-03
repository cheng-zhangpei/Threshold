package token

import (
	"Threshold/pkg/storage"
	"crypto/rand"
	"encoding/json"
	"fmt"
)

// Install encrypts the same committed token facts using THIS replica's local
// key. The encrypted blob is not replicated, since local keys differ.
func (s *Store) Install(entry Entry) error {
	if entry.Token == "" || entry.Username == "" || entry.ExpiresAt <= entry.CreatedAt {
		return fmt.Errorf("invalid committed admin token")
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ciphertext := s.gcm.Seal(nonce, nonce, raw, nil)
	return s.store.Update(func(tx storage.Tx) error { return tx.Put(tokenBucket, []byte(entry.Token), ciphertext) })
}
