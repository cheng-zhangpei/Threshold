package decision

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"Threshold/pkg/types"
	"Threshold/server/alert"
	"Threshold/server/portrait"
)

// Posture is a materialized enforcement fact produced by asynchronous
// behavioral analysis. The request path only reads this state; it never waits
// for heuristic scoring.
type Posture struct {
	Blocked      bool
	Reason       string
	RuleID       string
	Action       types.Action
	UpdatedAt    time.Time
	ExpiresAt    time.Time
	Generation   uint64
	Scope        string
	Subject      string
	ConnectionID string
}

type analysisKind uint8

const (
	analysisOperation analysisKind = iota
	analysisConnectionClosed
)

type analysisWork struct {
	kind       analysisKind
	ctx        *types.ConnectionContext
	request    *types.ParsedRequest
	risk       types.RiskLevel
	versions   [2]uint64 // user/device fencing versions at ingestion
	enqueuedAt time.Time
}

// AnalyzerConfig bounds both the queue and active evidence windows. TTL is an
// enforcement policy; expiry never removes an administrator's explicit blacklist.
type AnalyzerConfig struct {
	QueueSize       int
	Window          time.Duration
	BlockTTL        time.Duration
	MaxSubjects     int
	MaxWindowEvents int
}

func DefaultAnalyzerConfig() AnalyzerConfig {
	return AnalyzerConfig{4096, time.Minute, 15 * time.Minute, 10000, 4096}
}

type evidenceWindow struct {
	events   []types.EventRecord
	versions [2]uint64
	last     time.Time
}

type AnalyzerStats struct {
	Accepted      uint64 `json:"accepted"`
	Processed     uint64 `json:"processed"`
	Overflow      uint64 `json:"overflow"`
	Failures      uint64 `json:"failures"`
	QueueDepth    int    `json:"queue_depth"`
	MaxQueueLagMS uint64 `json:"max_queue_lag_ms"`
}

// AsyncAnalyzer separates evidence accumulation from synchronous enforcement.
// Operations are allowed according to the posture visible at admission time;
// findings affect subsequent operations and connections.
type AsyncAnalyzer struct {
	evaluator Evaluator
	portrait  *portrait.Store
	alerts    *alert.AlertQueue

	queue chan analysisWork
	mu    sync.RWMutex
	users map[string]Posture
	devs  map[string]Posture

	submitMu      sync.RWMutex
	stopped       bool
	stopOnce      sync.Once
	wg            sync.WaitGroup
	cfg           AnalyzerConfig
	windows       map[string]*evidenceWindow // worker-owned; never accessed by producers
	accepted      atomic.Uint64
	processed     atomic.Uint64
	overflow      atomic.Uint64
	failures      atomic.Uint64
	maxQueueLagMS atomic.Uint64
	sessionFlags  map[string]string // protected by mu; survives clear until close evidence is persisted
}

func NewAsyncAnalyzer(evaluator Evaluator, portraitStore *portrait.Store, alerts *alert.AlertQueue, queueSize int) *AsyncAnalyzer {
	cfg := DefaultAnalyzerConfig()
	if queueSize > 0 {
		cfg.QueueSize = queueSize
	}
	a, err := NewAsyncAnalyzerWithConfig(evaluator, portraitStore, alerts, cfg)
	if err != nil {
		panic(err)
	} // compatibility constructor; main uses the checked constructor
	return a
}

func NewAsyncAnalyzerWithConfig(evaluator Evaluator, portraitStore *portrait.Store, alerts *alert.AlertQueue, cfg AnalyzerConfig) (*AsyncAnalyzer, error) {
	if evaluator == nil || cfg.QueueSize <= 0 || cfg.Window <= 0 || cfg.BlockTTL <= 0 || cfg.MaxSubjects <= 0 || cfg.MaxWindowEvents <= 0 {
		return nil, fmt.Errorf("invalid portrait analyzer configuration")
	}
	a := &AsyncAnalyzer{
		evaluator: evaluator, portrait: portraitStore, alerts: alerts,
		queue: make(chan analysisWork, cfg.QueueSize), cfg: cfg, windows: make(map[string]*evidenceWindow),
		users: make(map[string]Posture), devs: make(map[string]Posture),
		sessionFlags: make(map[string]string),
	}
	if portraitStore != nil {
		data, err := portraitStore.LoadPostures()
		if err != nil {
			return nil, fmt.Errorf("load portrait postures: %w", err)
		}
		if len(data) > 0 {
			var saved struct {
				Users   map[string]Posture
				Devices map[string]Posture
			}
			if err := json.Unmarshal(data, &saved); err != nil {
				return nil, fmt.Errorf("invalid portrait posture snapshot: %w", err)
			}
			if saved.Users == nil || saved.Devices == nil {
				return nil, fmt.Errorf("invalid empty portrait posture maps")
			}
			for scope, entries := range map[string]map[string]Posture{"user": saved.Users, "device": saved.Devices} {
				for id, p := range entries {
					if id == "" || p.Subject != id || p.Scope != scope || p.Generation == 0 || (p.Blocked && (p.ExpiresAt.IsZero() || p.UpdatedAt.IsZero())) {
						return nil, fmt.Errorf("invalid portrait posture record: scope=%s subject=%q", scope, id)
					}
				}
			}
			a.users, a.devs = saved.Users, saved.Devices
		}
		if observer, ok := evaluator.(ConnectionObserver); ok {
			summaries, err := portraitStore.RecoverSummaries()
			if err != nil {
				return nil, err
			}
			for _, summary := range summaries {
				observer.ObserveConnection(summary)
			}
		}
	}
	a.wg.Add(1)
	go a.run()
	return a, nil
}

// ObserveOperation enqueues immutable evidence and returns immediately. Queue
// exhaustion cannot silently discard security evidence: that subject is
// blocked until an operator clears the posture or its configured TTL expires.
func (a *AsyncAnalyzer) ObserveOperation(ctx *types.ConnectionContext, request *types.ParsedRequest, risk types.RiskLevel) {
	if a == nil || ctx == nil || a.evaluator == nil {
		return
	}
	facts := ctx.ObservationFacts()
	// Concurrent streams may append between RecordEvent and ObserveOperation.
	// The request's own operation is authoritative for this evidence item.
	if request != nil && request.OpKey != "" {
		facts.Events = []types.EventRecord{{OpType: request.OpKey, Timestamp: time.Now()}}
	}
	work := analysisWork{kind: analysisOperation, ctx: facts, request: cloneParsedRequest(request), risk: risk, versions: a.versions(ctx.UserID, ctx.DeviceUUID)}
	if len(facts.Events) == 0 && request != nil {
		facts.Events = []types.EventRecord{{OpType: request.OpKey, Timestamp: time.Now()}}
	}
	if len(facts.Events) > 0 && len(facts.Events[0].OpType) > 4096 {
		a.enforce(facts, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_EVIDENCE_LIMIT", Reason: "operation metadata too large"}, work.versions)
		return
	}
	switch a.submit(work) {
	case submitFull:
		a.enforce(work.ctx, work.request, &types.Decision{
			Action: types.BLOCK, RuleID: "PORTRAIT_QUEUE_OVERFLOW",
			Reason: "portrait analysis queue exhausted; security evidence could not be accepted",
		}, work.versions)
	}
}

func cloneParsedRequest(request *types.ParsedRequest) *types.ParsedRequest {
	if request == nil {
		return nil
	}
	clone := *request
	// The heuristic engine does not consume secrets or payloads. Alerts retain
	// identity and bounded operation metadata only, never request bodies/cookies.
	clone.Body = nil
	clone.Headers = nil
	if len(clone.Path) > 4096 {
		clone.Path = clone.Path[:4096]
	}
	return &clone
}

// ObserveConnectionClosed moves summary persistence and baseline learning off
// the transport close path.
func (a *AsyncAnalyzer) ObserveConnectionClosed(ctx *types.ConnectionContext) {
	if a == nil || ctx == nil || a.portrait == nil {
		return
	}
	work := analysisWork{kind: analysisConnectionClosed, ctx: ctx.Snapshot()}
	work.versions = a.versions(ctx.UserID, ctx.DeviceUUID)
	work.ctx.EndedAt = time.Now()
	switch a.submit(work) {
	case submitFull:
		a.enforce(work.ctx, nil, &types.Decision{
			Action: types.BLOCK, RuleID: "PORTRAIT_QUEUE_OVERFLOW",
			Reason: "portrait close evidence could not be accepted",
		})
	}
}

// Blocked is the synchronous, O(1) enforcement check.
func (a *AsyncAnalyzer) Blocked(userID, deviceUUID string) (Posture, bool) {
	if a == nil {
		return Posture{}, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if posture, ok := a.devs[deviceUUID]; ok && postureActive(posture) {
		return posture, true
	}
	if posture, ok := a.users[userID]; ok && postureActive(posture) {
		return posture, true
	}
	return Posture{}, false
}

func (a *AsyncAnalyzer) Stop() {
	if a == nil {
		return
	}
	a.stopOnce.Do(func() {
		a.submitMu.Lock()
		a.stopped = true
		close(a.queue)
		a.submitMu.Unlock()
	})
	a.wg.Wait()
}

type submitResult uint8

const (
	submitAccepted submitResult = iota
	submitFull
	submitStopped
)

func (a *AsyncAnalyzer) submit(work analysisWork) submitResult {
	a.submitMu.RLock()
	defer a.submitMu.RUnlock()
	if a.stopped {
		return submitStopped
	}
	work.enqueuedAt = time.Now()
	select {
	case a.queue <- work:
		a.accepted.Add(1)
		return submitAccepted
	default:
		a.overflow.Add(1)
		return submitFull
	}
}

func (a *AsyncAnalyzer) run() {
	defer a.wg.Done()
	for work := range a.queue {
		a.process(work)
	}
}

// A faulty evaluator must fail its subject closed while keeping the worker
// available for other subjects. Producers still never wait for scoring.
func (a *AsyncAnalyzer) process(work analysisWork) {
	lag := uint64(time.Since(work.enqueuedAt).Milliseconds())
	for current := a.maxQueueLagMS.Load(); lag > current; current = a.maxQueueLagMS.Load() {
		if a.maxQueueLagMS.CompareAndSwap(current, lag) {
			break
		}
	}
	defer a.processed.Add(1)
	defer func() {
		if recovered := recover(); recovered != nil {
			a.failures.Add(1)
			a.enforce(work.ctx, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_EVALUATOR_PANIC", Reason: fmt.Sprint(recovered)}, work.versions)
		}
	}()
	switch work.kind {
	case analysisOperation:
		if a.versions(work.ctx.UserID, work.ctx.DeviceUUID) != work.versions {
			return
		}
		if !a.accumulate(&work) {
			return
		}
		var history []*types.ConnectionSummary
		if a.portrait != nil {
			var err error
			history, err = a.portrait.RecentHistoryChecked(work.ctx.UserID)
			if err != nil {
				a.failures.Add(1)
				a.enforce(work.ctx, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_HISTORY_READ_FAILED", Reason: err.Error()}, work.versions)
				return
			}
			history = a.historyAfterOverride(work.ctx, history)
		}
		decision := a.evaluator.Evaluate(work.ctx, history, work.risk)
		if shouldMaterializeBlock(decision) {
			a.enforce(work.ctx, work.request, decision, work.versions)
		}
	case analysisConnectionClosed:
		a.mu.Lock()
		remembered := a.sessionFlags[work.ctx.ConnectionID]
		delete(a.sessionFlags, work.ctx.ConnectionID)
		a.mu.Unlock()
		work.ctx.RecordTriggeredFlag(remembered)
		if posture, blocked := a.Blocked(work.ctx.UserID, work.ctx.DeviceUUID); blocked {
			work.ctx.RecordTriggeredFlag(posture.RuleID)
		}
		summary, err := a.portrait.RecordConnection(work.ctx)
		if err != nil {
			log.Printf("[portrait_async] persist close evidence failed: conn=%s err=%v", work.ctx.ConnectionID, err)
			a.enforce(work.ctx, nil, &types.Decision{Action: types.BLOCK, RuleID: "PORTRAIT_PERSIST_FAILED", Reason: err.Error()})
			return
		}
		if observer, ok := a.evaluator.(ConnectionObserver); ok && !summary.Replayed {
			observer.ObserveConnection(summary)
		}
	}
}

func shouldMaterializeBlock(decision *types.Decision) bool {
	if decision == nil {
		return true
	}
	return decision.Action == types.ALERT || decision.Action == types.QUARANTINE_AND_ALERT || !decision.Action.AllowsEffect()
}

func (a *AsyncAnalyzer) enforce(ctx *types.ConnectionContext, request *types.ParsedRequest, decision *types.Decision, expected ...[2]uint64) {
	if decision == nil {
		decision = &types.Decision{Action: types.BLOCK, RuleID: "PORTRAIT_NIL", Reason: "portrait evaluator returned nil"}
	}
	if decision.Action < types.ALLOW || decision.Action > types.BLACKLIST_DEVICE {
		decision = &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_INVALID_ACTION", Reason: "evaluator returned an unknown action"}
	}
	now := time.Now()
	posture := Posture{Blocked: true, Reason: decision.Reason, RuleID: decision.RuleID, Action: decision.Action, UpdatedAt: now, ExpiresAt: now.Add(a.cfg.BlockTTL), ConnectionID: ctx.ConnectionID}
	a.mu.Lock()
	if len(expected) > 0 && (a.users[ctx.UserID].Generation != expected[0][0] || a.devs[ctx.DeviceUUID].Generation != expected[0][1]) {
		a.mu.Unlock()
		return
	}
	deviceAlreadyBlocked := postureActive(a.devs[ctx.DeviceUUID])
	userAlreadyBlocked := postureActive(a.users[ctx.UserID])
	if ctx.ConnectionID != "" {
		a.sessionFlags[ctx.ConnectionID] = decision.RuleID
	}
	set := func(scope, id string, entries map[string]Posture) {
		if id != "" {
			value := posture
			value.Generation = entries[id].Generation + 1
			value.Scope = scope
			value.Subject = id
			entries[id] = value
		}
	}
	switch decision.Action {
	case types.BLOCK_DEVICE, types.BLACKLIST_DEVICE:
		set("device", ctx.DeviceUUID, a.devs)
	case types.BLOCK_LOGIN:
		set("user", ctx.UserID, a.users)
	default:
		set("device", ctx.DeviceUUID, a.devs)
		set("user", ctx.UserID, a.users)
	}
	if err := a.persistLocked(); err != nil {
		a.failures.Add(1)
		log.Printf("[portrait_async] posture persistence failed; memory enforcement retained: %v", err)
	}
	a.mu.Unlock()

	if !deviceAlreadyBlocked && !userAlreadyBlocked {
		log.Printf("[portrait_async] posture blocked: user=%s device=%s rule=%s action=%s reason=%s",
			ctx.UserID, ctx.DeviceUUID, decision.RuleID, decision.Action, decision.Reason)
		if a.alerts != nil {
			if request == nil {
				request = &types.ParsedRequest{ConnectionID: ctx.ConnectionID, UserID: ctx.UserID, DeviceUUID: ctx.DeviceUUID, Method: "PORTRAIT", Path: fmt.Sprintf("device/%s", ctx.DeviceUUID)}
			}
			a.alerts.Put(alert.AlertEntry{Request: request, Decision: decision})
		}
	}
}
