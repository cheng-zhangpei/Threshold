package portrait

import (
	"Threshold/pkg/types"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"Threshold/pkg/storage"
	_ "Threshold/pkg/types"
)

const MaxHistoryPerUser = 50

// ============================================================
// UserProfile 用户聚合画像
// 每次连接关闭时增量更新，用于决策引擎的跨连接判断
// ============================================================
type UserProfile struct {
	UserID             string    `json:"user_id"`
	TotalConnections   int       `json:"total_connections"`
	TrustedConnections int       `json:"trusted_connections"`
	UniqueDevices      int       `json:"unique_devices"`
	UniqueIPs          int       `json:"unique_ips"`
	TotalWriteOps      int       `json:"total_write_ops"`
	TotalEvents        int       `json:"total_events"`
	AlertCount         int       `json:"alert_count"`
	OffHoursCount      int       `json:"off_hours_count"`
	KnownDevices       []string  `json:"known_devices"`
	KnownIPs           []string  `json:"known_ips"`
	FirstSeenAt        time.Time `json:"first_seen_at"`
	LastSeenAt         time.Time `json:"last_seen_at"`
}

// RiskScore returns a composite risk score (0.0-1.0) based on portrait.
func (p *UserProfile) RiskScore() float64 {
	if p.TotalConnections == 0 {
		return 0.0
	}
	score := 0.0
	// Alert ratio: higher = riskier
	alertRatio := float64(p.AlertCount) / float64(p.TotalConnections)
	score += alertRatio * 0.4
	// Write ratio: higher = riskier
	if p.TotalEvents > 0 {
		writeRatio := float64(p.TotalWriteOps) / float64(p.TotalEvents)
		score += writeRatio * 0.2
	}
	// Device diversity: more devices = higher risk
	if p.UniqueDevices > 3 {
		score += 0.2
	} else if p.UniqueDevices > 1 {
		score += 0.1
	}
	// Off hours ratio
	offRatio := float64(p.OffHoursCount) / float64(p.TotalConnections)
	score += offRatio * 0.2

	if score > 1.0 {
		score = 1.0
	}
	return score
}

// ============================================================
// Store
// ============================================================
type Store struct {
	store        storage.Store
	historyLimit int
	mu           sync.Mutex
}

func NewStore(store storage.Store) *Store {
	return NewStoreWithHistoryLimit(store, MaxHistoryPerUser)
}

func NewStoreWithHistoryLimit(store storage.Store, historyLimit int) *Store {
	if historyLimit <= 0 || historyLimit > MaxHistoryPerUser {
		historyLimit = MaxHistoryPerUser
	}
	return &Store{store: store, historyLimit: historyLimit}
}

// ============================================================
// Blacklist
// ============================================================
func (s *Store) IsBlacklisted(deviceUUID string) bool {
	val := false
	s.store.View(func(tx storage.Tx) error {
		v, err := tx.Get(storage.BucketBlacklist, []byte(deviceUUID))
		if err == nil && v != nil {
			val = true
		}
		return nil
	})
	return val
}

func (s *Store) BlacklistDevice(deviceUUID string, reason string) error {
	return s.store.Update(func(tx storage.Tx) error {
		return tx.Put(storage.BucketBlacklist, []byte(deviceUUID), []byte(reason))
	})
}

// ============================================================
// ConnectionSummary persistence
// key format: userID + | + timestamp (lexicographic sort = chronological)
// ============================================================
func summaryKey(userID string, t time.Time, connectionID string) []byte {
	return []byte(userID + "|" + t.Format(time.RFC3339Nano) + "|" + connectionID)
}

func summaryPrefix(userID string) []byte {
	return []byte(userID + "|")
}

func (s *Store) AppendSummary(userID string, summary *types.ConnectionSummary) error {
	return s.store.Update(func(tx storage.Tx) error {
		data, err := json.Marshal(summary)
		if err != nil {
			return fmt.Errorf("marshal summary: %w", err)
		}
		key := summaryKey(userID, summary.ConnectedAt, summary.ConnectionID)
		if err := tx.Put(storage.BucketPortraits, key, data); err != nil {
			return err
		}
		// Trim: keep only last MaxHistoryPerUser entries
		return s.trimHistory(tx, userID)
	})
}

func (s *Store) trimHistory(tx storage.Tx, userID string) error {
	keys, _, err := tx.PrefixScan(storage.BucketPortraits, summaryPrefix(userID))
	if err != nil {
		return err
	}
	if len(keys) <= MaxHistoryPerUser {
		return nil
	}
	// keys are sorted chronologically, delete oldest
	toDelete := len(keys) - MaxHistoryPerUser
	for i := 0; i < toDelete; i++ {
		if err := tx.Delete(storage.BucketPortraits, keys[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetHistory(userID string, limit int) []*types.ConnectionSummary {
	result, _ := s.GetHistoryChecked(userID, limit)
	return result
}

func (s *Store) GetHistoryChecked(userID string, limit int) ([]*types.ConnectionSummary, error) {
	var result []*types.ConnectionSummary
	err := s.store.View(func(tx storage.Tx) error {
		keys, values, err := tx.PrefixScan(storage.BucketPortraits, summaryPrefix(userID))
		if err != nil {
			return err
		}
		// Return last N (most recent)
		start := 0
		if len(keys) > limit {
			start = len(keys) - limit
		}
		for i := start; i < len(keys); i++ {
			var s types.ConnectionSummary
			if err := json.Unmarshal(values[i], &s); err != nil {
				return err
			}
			result = append(result, &s)
		}
		return nil
	})
	return result, err
}

// RecentHistory applies the deployment's configured analysis window while the
// underlying store may retain a larger bounded audit history.
func (s *Store) RecentHistory(userID string) []*types.ConnectionSummary {
	return s.GetHistory(userID, s.historyLimit)
}

func (s *Store) RecentHistoryChecked(userID string) ([]*types.ConnectionSummary, error) {
	return s.GetHistoryChecked(userID, s.historyLimit)
}

// ============================================================
// UserProfile persistence
// ============================================================
func (s *Store) GetProfile(userID string) *UserProfile {
	result, _ := s.GetProfileChecked(userID)
	if result == nil {
		return &UserProfile{}
	}
	return result
}

func (s *Store) GetProfileChecked(userID string) (*UserProfile, error) {
	var p UserProfile
	err := s.store.View(func(tx storage.Tx) error {
		v, err := tx.Get(storage.BucketProfiles, []byte(userID))
		if err == storage.ErrKeyNotFound || (err == nil && v == nil) {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(v, &p)
	})
	return &p, err
}

func (s *Store) UpsertProfile(p *UserProfile) error {
	return s.store.Update(func(tx storage.Tx) error {
		data, err := json.Marshal(p)
		if err != nil {
			return fmt.Errorf("marshal profile: %w", err)
		}
		return tx.Put(storage.BucketProfiles, []byte(p.UserID), data)
	})
}

// ============================================================
// OnConnectionClose extracts summary + updates profile
// This is the main entry point called by Handler.CloseConnection
// ============================================================
func (s *Store) OnConnectionClose(ctx *types.ConnectionContext) error {
	_, err := s.RecordConnection(ctx)
	return err
}

// RecordConnection persists a completed connection and returns the exact
// summary that was committed. A learning engine can consume this value after
// persistence without rebuilding a subtly different summary.
func (s *Store) RecordConnection(ctx *types.ConnectionContext) (*types.ConnectionSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 1. Extract ConnectionSummary from ConnectionContext
	summary := s.extractSummary(ctx)

	// Summary and aggregates are one atomic transaction. Duplicate close
	// delivery returns the stored summary without double-counting learning.
	err := s.store.Update(func(tx storage.Tx) error {
		key := summaryKey(ctx.UserID, ctx.ConnectedAt, ctx.ConnectionID)
		previous, err := tx.Get(storage.BucketPortraits, key)
		if err != nil && err != storage.ErrKeyNotFound {
			return err
		}
		if len(previous) > 0 {
			err := json.Unmarshal(previous, summary)
			summary.Replayed = true
			return err
		}
		profile := &UserProfile{UserID: ctx.UserID, FirstSeenAt: ctx.ConnectedAt}
		data, err := tx.Get(storage.BucketProfiles, []byte(ctx.UserID))
		if err != nil && err != storage.ErrKeyNotFound {
			return err
		}
		if len(data) > 0 {
			if err := json.Unmarshal(data, profile); err != nil {
				return err
			}
		}
		s.updateProfile(profile, ctx, summary)
		data, err = json.Marshal(summary)
		if err != nil {
			return err
		}
		if err := tx.Put(storage.BucketPortraits, key, data); err != nil {
			return err
		}
		data, err = json.Marshal(profile)
		if err != nil {
			return err
		}
		if err := tx.Put(storage.BucketProfiles, []byte(ctx.UserID), data); err != nil {
			return err
		}
		return s.trimHistory(tx, ctx.UserID)
	})
	if err != nil {
		return nil, err
	}
	return summary, nil
}

func (s *Store) extractSummary(ctx *types.ConnectionContext) *types.ConnectionSummary {
	endedAt := ctx.EndedAt
	if endedAt.IsZero() {
		endedAt = time.Now()
	}
	eventCounts := ctx.EventCounts()
	writeRatio := ctx.WriteRatio()
	totalEvents := ctx.EventTotal()

	writeOps := 0
	for op, cnt := range eventCounts {
		if !isPortraitRead(op) {
			writeOps += cnt
		}
	}

	offHoursWrites := ctx.OffHoursWriteTotal()

	return &types.ConnectionSummary{
		ConnectionID:   ctx.ConnectionID,
		UserID:         ctx.UserID,
		DeviceUUID:     ctx.DeviceUUID,
		ConnectedAt:    ctx.ConnectedAt,
		EndedAt:        endedAt,
		DurationSec:    endedAt.Sub(ctx.ConnectedAt).Seconds(),
		IP:             ctx.IP,
		EventCounts:    eventCounts,
		FlagsTriggered: ctx.TriggeredFlagsSnapshot(),
		OffHoursWrites: offHoursWrites,
		TotalEvents:    totalEvents,
		WriteRatio:     writeRatio,
	}
}

func (s *Store) updateProfile(p *UserProfile, ctx *types.ConnectionContext, summary *types.ConnectionSummary) {

	p.TotalConnections++
	if len(summary.FlagsTriggered) == 0 && summary.TotalEvents > 0 {
		p.TrustedConnections++
	}
	p.TotalEvents += summary.TotalEvents
	p.TotalWriteOps += countWriteOps(summary.EventCounts)
	p.LastSeenAt = summary.EndedAt

	if len(summary.FlagsTriggered) > 0 {
		p.AlertCount++
	}
	if summary.OffHoursWrites > 0 {
		p.OffHoursCount++
	}

	// Track unique devices
	if !containsStr(p.KnownDevices, ctx.DeviceUUID) {
		p.KnownDevices = append(p.KnownDevices, ctx.DeviceUUID)
		p.UniqueDevices = len(p.KnownDevices)
	}
	// Track unique IPs
	if !containsStr(p.KnownIPs, ctx.IP) {
		p.KnownIPs = append(p.KnownIPs, ctx.IP)
		p.UniqueIPs = len(p.KnownIPs)
	}

}

func countWriteOps(eventCounts map[string]int) int {
	n := 0
	for op, cnt := range eventCounts {
		if !isPortraitRead(op) {
			n += cnt
		}
	}
	return n
}

func isPortraitRead(op string) bool {
	normalized := strings.TrimSpace(op)
	return strings.HasPrefix(normalized, "GET ") ||
		strings.HasPrefix(normalized, "HEAD ") ||
		strings.HasPrefix(normalized, "OPTIONS ")
}

func containsStr(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
