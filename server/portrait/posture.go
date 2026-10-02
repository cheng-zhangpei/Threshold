package portrait

import "Threshold/pkg/storage"

const postureKey = "portrait/postures/v1"

// SavePostures uses the existing single-node database. The caller owns schema
// validation and serializes posture updates; Bolt commits the snapshot atomically.
func (s *Store) SavePostures(data []byte) error {
	return s.store.Update(func(tx storage.Tx) error { return tx.Put(storage.BucketControlPlane, []byte(postureKey), data) })
}

func (s *Store) LoadPostures() ([]byte, error) {
	var result []byte
	err := s.store.View(func(tx storage.Tx) error {
		data, err := tx.Get(storage.BucketControlPlane, []byte(postureKey))
		if err == storage.ErrKeyNotFound {
			return nil
		}
		result = append([]byte(nil), data...)
		return err
	})
	return result, err
}
