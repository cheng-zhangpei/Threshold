package decision

import (
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/storage"
	"Threshold/pkg/types"
	"Threshold/server/alert"
	v2 "Threshold/server/decision/v2"
	"Threshold/server/portrait"
)

type functionEvaluator func(*types.ConnectionContext) *types.Decision

func (f functionEvaluator) Evaluate(ctx *types.ConnectionContext, _ []*types.ConnectionSummary, _ types.RiskLevel) *types.Decision {
	return f(ctx)
}

func waitProcessed(t *testing.T, a *AsyncAnalyzer, count uint64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for a.Stats().Processed < count {
		if time.Now().After(deadline) {
			t.Fatalf("worker stalled: %+v", a.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

func observe(a *AsyncAnalyzer, id, device, target, op string) {
	ctx := &types.ConnectionContext{ConnectionID: id, UserID: "user", DeviceUUID: device, TargetAddr: target, ConnectedAt: time.Now()}
	ctx.RecordEvent(op)
	a.ObserveOperation(ctx, &types.ParsedRequest{OpKey: op, DeviceUUID: device, UserID: "user", ConnectionID: id}, types.L0)
}

func TestProductionCrossConnectionWindowIsolation(t *testing.T) {
	a := NewAsyncAnalyzer(v2.NewDefaultEngine(nil), nil, nil, 32)
	defer a.Stop()
	observe(a, "1", "device", "a:80", "DELETE /x")
	observe(a, "2", "device", "b:80", "DELETE /x")
	observe(a, "3", "other", "a:80", "DELETE /x")
	observe(a, "4", "device", "a:80", "DELETE /y")
	waitProcessed(t, a, 4)
	if _, blocked := a.Blocked("user", "device"); blocked {
		t.Fatal("unrelated target/device contaminated window")
	}
	observe(a, "5", "device", "a:80", "DELETE /z")
	waitProcessed(t, a, 5)
	if p, blocked := a.Blocked("user", "device"); !blocked || p.RuleID != "HARD_BULK_DELETE" {
		t.Fatalf("connection splitting evaded rule: %+v", p)
	}
	if _, blocked := a.Blocked("user", "other"); blocked {
		t.Fatal("device rule blocked unrelated device")
	}
}

func TestProductionWindowExpiryAndLegalBatchPolicy(t *testing.T) {
	cfg := DefaultAnalyzerConfig()
	cfg.Window = 5 * time.Millisecond
	a, err := NewAsyncAnalyzerWithConfig(v2.NewDefaultEngine(nil), nil, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	observe(a, "1", "device", "a", "DELETE /x")
	waitProcessed(t, a, 1)
	time.Sleep(10 * time.Millisecond)
	observe(a, "2", "device", "a", "DELETE /y")
	observe(a, "3", "device", "a", "DELETE /z")
	waitProcessed(t, a, 3)
	if _, blocked := a.Blocked("user", "device"); blocked {
		t.Fatal("expired event retained")
	}
	policy := v2.DefaultEngineConfig()
	policy.DeleteThreshold = 20
	b := NewAsyncAnalyzer(v2.NewEngine(policy, nil), nil, nil, 32)
	defer b.Stop()
	for i := 0; i < 10; i++ {
		observe(b, fmt.Sprint(i), "legal", "a", "DELETE /x")
	}
	waitProcessed(t, b, 10)
	if _, blocked := b.Blocked("user", "legal"); blocked {
		t.Fatal("configured legal batch blocked")
	}
}

func TestProductionPostureRestartClearFenceAndTTL(t *testing.T) {
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ps := portrait.NewStore(db)
	cfg := DefaultAnalyzerConfig()
	cfg.BlockTTL = time.Hour
	a, err := NewAsyncAnalyzerWithConfig(v2.NewDefaultEngine(ps), ps, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		observe(a, fmt.Sprint(i), "device", "a", "DELETE /x")
	}
	waitProcessed(t, a, 3)
	a.Stop()
	b, err := NewAsyncAnalyzerWithConfig(v2.NewDefaultEngine(ps), ps, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	p, blocked := b.Blocked("user", "device")
	if !blocked {
		t.Fatal("posture lost at restart")
	}
	if _, err := b.Clear("device", "device", p.Generation+1); err == nil {
		t.Fatal("stale generation accepted")
	}
	if _, err := b.Clear("device", "device", p.Generation); err != nil {
		t.Fatal(err)
	}
	if _, blocked := b.Blocked("user", "device"); blocked {
		t.Fatal("clear ineffective")
	}
	cfg.BlockTTL = 5 * time.Millisecond
	c, err := NewAsyncAnalyzerWithConfig(functionEvaluator(func(*types.ConnectionContext) *types.Decision {
		return &types.Decision{Action: types.ALERT, RuleID: "ttl"}
	}), nil, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	observe(c, "ttl", "ttl", "a", "GET /ok")
	waitProcessed(t, c, 1)
	time.Sleep(10 * time.Millisecond)
	if _, blocked := c.Blocked("user", "ttl"); blocked {
		t.Fatal("TTL failed")
	}
}

func TestProductionClearFencesQueuedFinding(t *testing.T) {
	e := &gatedEvaluator{started: make(chan struct{}, 1), release: make(chan struct{})}
	a := NewAsyncAnalyzer(e, nil, nil, 4)
	observe(a, "old", "device", "a", "GET /ok")
	<-e.started
	ctx := &types.ConnectionContext{UserID: "user", DeviceUUID: "device"}
	a.enforce(ctx, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "operator"})
	p, _ := a.Blocked("user", "device")
	if _, err := a.Clear("device", "device", p.Generation); err != nil {
		t.Fatal(err)
	}
	close(e.release)
	a.Stop()
	if _, blocked := a.Blocked("user", "device"); blocked {
		t.Fatal("old queued finding undid clear")
	}
}

func TestProductionFaultActionsAndAlertRedaction(t *testing.T) {
	for _, tc := range []struct {
		name    string
		action  types.Action
		blocked bool
	}{{"allow", types.ALLOW, false}, {"audit", types.AUDIT, false}, {"alert", types.ALERT, true}, {"quarantine", types.QUARANTINE_AND_ALERT, true}, {"block", types.BLOCK, true}, {"device", types.BLOCK_DEVICE, true}, {"login", types.BLOCK_LOGIN, true}, {"throttle", types.THROTTLE, true}} {
		t.Run(tc.name, func(t *testing.T) {
			q := alert.NewAlertQueue()
			a := NewAsyncAnalyzer(functionEvaluator(func(*types.ConnectionContext) *types.Decision {
				return &types.Decision{Action: tc.action, RuleID: "test"}
			}), nil, q, 4)
			ctx := &types.ConnectionContext{UserID: "user", DeviceUUID: "device"}
			ctx.RecordEvent("GET /ok")
			a.ObserveOperation(ctx, &types.ParsedRequest{OpKey: "GET /ok", Body: []byte("secret"), Headers: map[string]string{"Cookie": "secret"}}, types.L0)
			a.Stop()
			_, blocked := a.Blocked("user", "device")
			if blocked != tc.blocked {
				t.Fatalf("blocked=%t", blocked)
			}
			for _, entry := range q.Drain() {
				if len(entry.Request.Body) != 0 || len(entry.Request.Headers) != 0 {
					t.Fatal("secrets retained")
				}
			}
		})
	}
	for _, tc := range []struct {
		name, rule string
		evaluator  functionEvaluator
	}{{"nil", "PORTRAIT_NIL", func(*types.ConnectionContext) *types.Decision { return nil }}, {"panic", "PORTRAIT_EVALUATOR_PANIC", func(*types.ConnectionContext) *types.Decision { panic("broken") }}} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAsyncAnalyzer(tc.evaluator, nil, nil, 4)
			observe(a, "fault", "device", "a", "GET /x")
			a.Stop()
			p, blocked := a.Blocked("user", "device")
			if !blocked || p.RuleID != tc.rule {
				t.Fatalf("fault failed open: %+v", p)
			}
		})
	}
}

func TestProductionResourceBudgets(t *testing.T) {
	allow := functionEvaluator(func(*types.ConnectionContext) *types.Decision { return &types.Decision{Action: types.ALLOW} })
	for _, tc := range []struct {
		name, rule string
		configure  func(*AnalyzerConfig)
		device     string
	}{{"window", "PORTRAIT_WINDOW_LIMIT", func(c *AnalyzerConfig) { c.MaxWindowEvents = 1 }, "device"}, {"subjects", "PORTRAIT_SUBJECT_LIMIT", func(c *AnalyzerConfig) { c.MaxSubjects = 1 }, "other"}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultAnalyzerConfig()
			tc.configure(&cfg)
			a, err := NewAsyncAnalyzerWithConfig(allow, nil, nil, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Stop()
			observe(a, "1", "device", "a", "GET /1")
			observe(a, "2", tc.device, "a", "GET /2")
			waitProcessed(t, a, 2)
			p, blocked := a.Blocked("user", tc.device)
			if !blocked || p.RuleID != tc.rule {
				t.Fatalf("resource bound ignored: %+v", p)
			}
		})
	}
}

type failingStore struct {
	storage.Store
	fail     atomic.Bool
	readFail atomic.Bool
}

func (s *failingStore) View(fn func(storage.Tx) error) error {
	if s.readFail.Load() {
		return fmt.Errorf("injected read failure")
	}
	return s.Store.View(fn)
}

func (s *failingStore) Update(fn func(storage.Tx) error) error {
	if s.fail.Load() {
		return fmt.Errorf("injected disk failure")
	}
	return s.Store.Update(fn)
}

func TestProductionPersistenceFailureAndCorruptStartup(t *testing.T) {
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fs := &failingStore{Store: db}
	ps := portrait.NewStore(fs)
	a := NewAsyncAnalyzer(functionEvaluator(func(*types.ConnectionContext) *types.Decision {
		return &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "test"}
	}), ps, nil, 4)
	fs.fail.Store(true)
	observe(a, "fault", "device", "a", "GET /ok")
	waitProcessed(t, a, 1)
	p, blocked := a.Blocked("user", "device")
	if !blocked || a.Stats().Failures == 0 {
		t.Fatal("disk failure ignored")
	}
	if _, err := a.Clear("device", "device", p.Generation); err == nil {
		t.Fatal("failed clear reported success")
	}
	if _, blocked := a.Blocked("user", "device"); !blocked {
		t.Fatal("failed clear removed enforcement")
	}
	a.ObserveConnectionClosed(&types.ConnectionContext{UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now()})
	a.Stop()
	fs.fail.Store(false)
	if err := ps.SavePostures([]byte("broken")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAsyncAnalyzerWithConfig(v2.NewDefaultEngine(ps), ps, nil, DefaultAnalyzerConfig()); err == nil {
		t.Fatal("corrupt startup silently accepted")
	}
}

func TestProductionHistoryReadFailureAndPostStopSafety(t *testing.T) {
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fs := &failingStore{Store: db}
	ps := portrait.NewStore(fs)
	a := NewAsyncAnalyzer(v2.NewDefaultEngine(ps), ps, nil, 4)
	fs.readFail.Store(true)
	observe(a, "read-fault", "device", "a", "GET /ok")
	a.Stop()
	if p, blocked := a.Blocked("user", "device"); !blocked || p.RuleID != "PORTRAIT_HISTORY_READ_FAILED" {
		t.Fatalf("read failure did not block: %+v", p)
	}
	// Concurrent producers racing Stop cannot send on a closed queue.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			observe(a, "stopped", "other", "a", "GET /ok")
		}
		close(done)
	}()
	a.Stop()
	<-done
}

func TestProductionEvidenceLimitAndSemanticCorruption(t *testing.T) {
	a := NewAsyncAnalyzer(v2.NewDefaultEngine(nil), nil, nil, 4)
	defer a.Stop()
	observe(a, "large", "device", "a", string(make([]byte, 4097)))
	if p, blocked := a.Blocked("user", "device"); !blocked || p.RuleID != "PORTRAIT_EVIDENCE_LIMIT" {
		t.Fatalf("oversized evidence not bounded: %+v", p)
	}
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ps := portrait.NewStore(db)
	if err := ps.SavePostures([]byte(`{"Users":{},"Devices":{"device":{"Blocked":true}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAsyncAnalyzerWithConfig(v2.NewDefaultEngine(ps), ps, nil, DefaultAnalyzerConfig()); err == nil {
		t.Fatal("semantically corrupt posture accepted")
	}
}

func TestProductionFindingSurvivesClearForBaselineExclusion(t *testing.T) {
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ps := portrait.NewStore(db)
	engine := v2.NewDefaultEngine(ps)
	a := NewAsyncAnalyzer(engine, ps, nil, 8)
	ctx := &types.ConnectionContext{ConnectionID: "flagged", UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now()}
	for i := 0; i < 3; i++ {
		ctx.RecordEvent("DELETE /x")
		a.ObserveOperation(ctx, &types.ParsedRequest{OpKey: "DELETE /x"}, types.L0)
	}
	waitProcessed(t, a, 3)
	p, _ := a.Blocked("user", "device")
	if _, err := a.Clear("device", "device", p.Generation); err != nil {
		t.Fatal(err)
	}
	a.ObserveConnectionClosed(ctx)
	a.Stop()
	if engine.Baseline().GetBaseline("device") != nil {
		t.Fatal("cleared alert contaminated baseline")
	}
	history := ps.RecentHistory("user")
	if len(history) != 1 || len(history[0].FlagsTriggered) == 0 {
		t.Fatal("clear erased historical evidence")
	}
}

func TestProductionClearFencesHistoricalRepeatOffender(t *testing.T) {
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ps := portrait.NewStore(db)
	for i := 0; i < 3; i++ {
		ctx := &types.ConnectionContext{ConnectionID: fmt.Sprint(i), UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now().Add(-time.Hour)}
		ctx.RecordEvent("GET /old")
		ctx.RecordTriggeredFlag("old-finding")
		if _, err := ps.RecordConnection(ctx); err != nil {
			t.Fatal(err)
		}
	}
	a := NewAsyncAnalyzer(v2.NewDefaultEngine(ps), ps, nil, 8)
	defer a.Stop()
	a.enforce(&types.ConnectionContext{UserID: "user", DeviceUUID: "device"}, nil, &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "old-finding"})
	p, _ := a.Blocked("user", "device")
	if _, err := a.Clear("device", "device", p.Generation); err != nil {
		t.Fatal(err)
	}
	observe(a, "new", "device", "a", "GET /normal")
	waitProcessed(t, a, 1)
	if p, blocked := a.Blocked("user", "device"); blocked {
		t.Fatalf("historical evidence immediately undid clear: %+v", p)
	}
	if len(ps.RecentHistory("user")) != 3 {
		t.Fatal("clear destroyed audit records")
	}
}

func TestProductionInvalidActionAndAdministrativeView(t *testing.T) {
	a := NewAsyncAnalyzer(functionEvaluator(func(*types.ConnectionContext) *types.Decision { return &types.Decision{Action: types.Action(-1)} }), nil, nil, 4)
	defer a.Stop()
	observe(a, "invalid", "device", "a", "GET /ok")
	waitProcessed(t, a, 1)
	p, blocked := a.Blocked("user", "device")
	if !blocked || p.RuleID != "PORTRAIT_INVALID_ACTION" {
		t.Fatal("unknown action failed open")
	}
	listed := a.Postures()
	if len(listed) != 1 || listed[0].Subject != "device" {
		t.Fatalf("view incorrect: %+v", listed)
	}
	if _, err := a.Clear("invalid", "device", p.Generation); err == nil {
		t.Fatal("invalid scope accepted")
	}
	if _, err := a.Clear("device", "missing", 1); err == nil {
		t.Fatal("unknown subject accepted")
	}
	if _, err := a.Clear("device", "device", p.Generation); err != nil {
		t.Fatal(err)
	}
	if listed := a.Postures(); len(listed) != 1 || listed[0].Blocked {
		t.Fatal("cleared administrative view incorrect")
	}
}

func TestProductionConcurrentSubmitAndStop(t *testing.T) {
	a := NewAsyncAnalyzer(functionEvaluator(func(*types.ConnectionContext) *types.Decision { return &types.Decision{Action: types.ALLOW} }), nil, nil, 256)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for actor := 0; actor < 4; actor++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < 100; i++ {
				observe(a, fmt.Sprint(id, i), fmt.Sprint(id), "a", "GET /normal")
			}
		}(actor)
	}
	wg.Add(1)
	go func() { defer wg.Done(); <-start; a.Stop() }()
	close(start)
	wg.Wait()
	a.Stop()
}
