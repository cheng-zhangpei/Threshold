package admin

import (
	"Threshold/pkg/storage"
	"fmt"
)

type Credential struct {
	Username  string `json:"username"`
	Hash      []byte `json:"hash"`
	CreatedAt string `json:"created_at"`
}

// InstallCredential consumes a hash generated once before consensus, not a
// plaintext password. Replica-local timestamps and random salts are forbidden.
func (s *Store) InstallCredential(c Credential) error {
	if c.Username == "" || len(c.Hash) == 0 {
		return fmt.Errorf("invalid committed credential")
	}
	return s.store.Update(func(tx storage.Tx) error {
		if err := tx.Put(adminBucket, []byte("admin"), []byte(c.Username)); err != nil {
			return err
		}
		if err := tx.Put(adminBucket, []byte("admin:"+c.Username+":hash"), c.Hash); err != nil {
			return err
		}
		return tx.Put(adminBucket, []byte("admin:"+c.Username+":created"), []byte(c.CreatedAt))
	})
}
