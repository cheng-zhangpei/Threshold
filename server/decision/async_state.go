package decision

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"Threshold/pkg/types"
)

func postureActive(p Posture) bool {
	return p.Blocked && (p.ExpiresAt.IsZero() || time.Now().Before(p.ExpiresAt))
}

func (a *AsyncAnalyzer) versions(user, device string) [2]uint64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return [2]uint64{a.users[user].Generation, a.devs[device].Generation}
}

func (a *AsyncAnalyzer) persistLocked() error {
	if a.portrait == nil {
		return nil
	}
	data, err := json.Marshal(struct{ Users, Devices map[string]Posture }{a.users, a.devs})
	if err != nil {
		return err
	}
	return a.portrait.SavePostures(data)
}

// Postures includes expired and cleared tombstones for operator inspection and
// optimistic concurrency. Enforcement uses Blocked, not this administrative view.
func (a *AsyncAnalyzer) Postures() []Posture {
	a.mu.RLock()
	defer a.mu.RUnlock()
	result := make([]Posture, 0, len(a.users)+len(a.devs))
	for _, p := range a.users {
		p.Blocked = postureActive(p)
		result = append(result, p)
	}
	for _, p := range a.devs {
		p.Blocked = postureActive(p)
		result = append(result, p)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Scope == result[j].Scope {
			return result[i].Subject < result[j].Subject
		}
		return result[i].Scope < result[j].Scope
	})
	return result
}

// Clear persists an unblock before publishing it. Generation fences evidence
// queued before the administrator's override. Explicit blacklists are separate.
func (a *AsyncAnalyzer) Clear(scope, id string, expected uint64) (Posture, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entries := a.devs
	if scope == "user" {
		entries = a.users
	} else if scope != "device" {
		return Posture{}, fmt.Errorf("scope must be user or device")
	}
	previous, exists := entries[id]
	if id == "" || !exists {
		return Posture{}, fmt.Errorf("portrait posture not found")
	}
	if previous.Generation != expected {
		return Posture{}, fmt.Errorf("portrait generation conflict: current=%d", previous.Generation)
	}
	cleared := previous
	cleared.Blocked = false
	cleared.Generation++
	cleared.UpdatedAt = time.Now()
	cleared.Reason = "administrator cleared posture"
	entries[id] = cleared
	if err := a.persistLocked(); err != nil {
		entries[id] = previous
		return Posture{}, err
	}
	return cleared, nil
}

func (a *AsyncAnalyzer) Stats() AnalyzerStats {
	return AnalyzerStats{Accepted: a.accepted.Load(), Processed: a.processed.Load(), Overflow: a.overflow.Load(), Failures: a.failures.Load(), QueueDepth: len(a.queue), MaxQueueLagMS: a.maxQueueLagMS.Load()}
}

// Administrative release also fences historical repeat-offender evidence.
// Audit records remain intact; only connections admitted after release may
// contribute new repeat-offender strikes. TTL release follows the same rule.
func (a *AsyncAnalyzer) historyAfterOverride(ctx *types.ConnectionContext, history []*types.ConnectionSummary) []*types.ConnectionSummary {
	a.mu.RLock()
	defer a.mu.RUnlock()
	cutoff := time.Time{}
	for _, p := range []Posture{a.users[ctx.UserID], a.devs[ctx.DeviceUUID]} {
		released := time.Time{}
		if p.Generation > 0 && !p.Blocked {
			released = p.UpdatedAt
		} else if p.Generation > 0 && !postureActive(p) {
			released = p.ExpiresAt
		}
		if released.After(cutoff) {
			cutoff = released
		}
	}
	if cutoff.IsZero() {
		return history
	}
	result := make([]*types.ConnectionSummary, 0, len(history))
	for _, summary := range history {
		if !summary.ConnectedAt.Before(cutoff) {
			result = append(result, summary)
		}
	}
	return result
}

// accumulate is worker-owned and groups attempts by user/device/target. Opening
// another connection cannot reset the configured evidence window. Unrelated
// targets never share delete counters. The target is a route fact, not an AppID.
func (a *AsyncAnalyzer) accumulate(work *analysisWork) bool {
	now := time.Now()
	keyBytes, _ := json.Marshal([3]string{work.ctx.UserID, work.ctx.DeviceUUID, work.ctx.TargetAddr})
	key := string(keyBytes)
	window := a.windows[key]
	if window == nil || window.versions != work.versions {
		if len(a.windows) >= a.cfg.MaxSubjects {
			for id, candidate := range a.windows {
				if now.Sub(candidate.last) >= a.cfg.Window {
					delete(a.windows, id)
				}
			}
			if len(a.windows) >= a.cfg.MaxSubjects && window == nil {
				a.enforce(work.ctx, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_SUBJECT_LIMIT", Reason: "active portrait subject budget exhausted"}, work.versions)
				return false
			}
		}
		window = &evidenceWindow{versions: work.versions}
		a.windows[key] = window
	}
	// Queue delay cannot turn an observed burst into unrelated events.
	observedAt := now
	if len(work.ctx.Events) > 0 {
		observedAt = work.ctx.Events[len(work.ctx.Events)-1].Timestamp
	}
	if len(window.events) > 0 && window.events[len(window.events)-1].Timestamp.After(observedAt) {
		observedAt = window.events[len(window.events)-1].Timestamp
	}
	cutoff := observedAt.Add(-a.cfg.Window)
	first := 0
	for first < len(window.events) && window.events[first].Timestamp.Before(cutoff) {
		first++
	}
	if first > 0 {
		window.events = append([]types.EventRecord(nil), window.events[first:]...)
	}
	if len(work.ctx.Events) > 0 {
		if len(window.events) >= a.cfg.MaxWindowEvents {
			a.enforce(work.ctx, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_WINDOW_LIMIT", Reason: "portrait window event budget exhausted"}, work.versions)
			return false
		}
		window.events = append(window.events, work.ctx.Events[len(work.ctx.Events)-1])
		if len(window.events) > 1 && window.events[len(window.events)-2].Timestamp.After(window.events[len(window.events)-1].Timestamp) {
			sort.SliceStable(window.events, func(i, j int) bool { return window.events[i].Timestamp.Before(window.events[j].Timestamp) })
		}
	}
	window.last = now
	work.ctx.Events = append([]types.EventRecord(nil), window.events...)
	return true
}
