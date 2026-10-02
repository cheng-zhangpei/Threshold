package decision

import (
	"testing"
	"time"

	"Threshold/pkg/types"
	"Threshold/server/alert"
)

type gatedEvaluator struct {
	started chan struct{}
	release chan struct{}
}

func (e *gatedEvaluator) Evaluate(*types.ConnectionContext, []*types.ConnectionSummary, types.RiskLevel) *types.Decision {
	select {
	case e.started <- struct{}{}:
	default:
	}
	<-e.release
	return &types.Decision{Action: types.ALERT, RuleID: "ASYNC_ALERT", Reason: "historical anomaly"}
}

func TestAsyncAnalyzerDoesNotDelayCurrentOperationAndBlocksFuture(t *testing.T) {
	evaluator := &gatedEvaluator{started: make(chan struct{}, 1), release: make(chan struct{})}
	analyzer := NewAsyncAnalyzer(evaluator, nil, nil, 4)
	ctx := &types.ConnectionContext{ConnectionID: "conn", UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now()}
	ctx.RecordEvent("GET /legal")

	returned := make(chan struct{})
	go func() {
		analyzer.ObserveOperation(ctx, &types.ParsedRequest{ConnectionID: "conn", Method: "GET", Path: "/legal"}, types.L0)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("ObserveOperation waited for heuristic evaluation")
	}
	select {
	case <-evaluator.started:
	case <-time.After(time.Second):
		t.Fatal("background evaluator did not start")
	}
	if _, blocked := analyzer.Blocked("user", "device"); blocked {
		t.Fatal("posture changed before asynchronous finding completed")
	}
	close(evaluator.release)
	deadline := time.Now().Add(time.Second)
	for {
		posture, blocked := analyzer.Blocked("user", "device")
		if blocked {
			if posture.RuleID != "ASYNC_ALERT" {
				t.Fatalf("unexpected posture: %#v", posture)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("finding did not materialize a posture")
		}
		time.Sleep(time.Millisecond)
	}
	analyzer.Stop()
}

func TestAsyncAnalyzerQueueOverflowFailsClosed(t *testing.T) {
	evaluator := &gatedEvaluator{started: make(chan struct{}, 1), release: make(chan struct{})}
	analyzer := NewAsyncAnalyzer(evaluator, nil, nil, 1)
	analyzer.alerts = alert.NewAlertQueue()
	ctx := &types.ConnectionContext{ConnectionID: "conn", UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now()}
	ctx.RecordEvent("GET /one")
	analyzer.ObserveOperation(ctx, nil, types.L0)
	select {
	case <-evaluator.started:
	case <-time.After(time.Second):
		t.Fatal("background evaluator did not start")
	}
	analyzer.ObserveOperation(ctx, nil, types.L0)                                                                                                             // occupies the only queued slot
	analyzer.ObserveOperation(ctx, &types.ParsedRequest{OpKey: "GET /one", Body: []byte("secret"), Headers: map[string]string{"Cookie": "secret"}}, types.L0) // overflow must also redact secrets
	posture, blocked := analyzer.Blocked("user", "device")
	if !blocked || posture.RuleID != "PORTRAIT_QUEUE_OVERFLOW" {
		t.Fatalf("overflow posture=%#v blocked=%t", posture, blocked)
	}
	entries := analyzer.alerts.Drain()
	if len(entries) != 1 || len(entries[0].Request.Body) != 0 || len(entries[0].Request.Headers) != 0 {
		t.Fatal("overflow alert retained sensitive payload")
	}
	close(evaluator.release)
	analyzer.Stop()
}
