package portrait

import (
	"encoding/json"
	"fmt"
	"sort"

	"Threshold/pkg/storage"
	"Threshold/pkg/types"
)

// RecoverSummaries restores retained evidence in chronological order. Corrupt
// evidence prevents startup instead of silently inventing a clean baseline.
func (s *Store) RecoverSummaries() ([]*types.ConnectionSummary, error) {
	var result []*types.ConnectionSummary
	err := s.store.View(func(tx storage.Tx) error {
		return tx.ForEach(storage.BucketPortraits, func(key, value []byte) error {
			// 两层画像共桶，精确跳过 Agent 快照键；其损坏由 GetAgentProfile 报错。
			// 不能只匹配字符串前缀，以免隐藏历史连接证据中的损坏。
			if isAgentProfileKey(key) {
				return nil
			}
			var summary types.ConnectionSummary
			if err := json.Unmarshal(value, &summary); err != nil {
				return fmt.Errorf("corrupt portrait summary: %w", err)
			}
			result = append(result, &summary)
			return nil
		})
	})
	sort.SliceStable(result, func(i, j int) bool { return result[i].EndedAt.Before(result[j].EndedAt) })
	return result, err
}
