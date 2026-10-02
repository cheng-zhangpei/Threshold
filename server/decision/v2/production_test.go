package v2

import (
	"math"
	"testing"
	"time"

	"Threshold/pkg/types"
	"Threshold/server/portrait"
)

func inputFor(ops ...string) *EvaluateInput {
	ctx := &types.ConnectionContext{UserID: "user", DeviceUUID: "device", ConnectedAt: time.Date(2026, 10, 2, 14, 0, 0, 0, time.UTC)}
	for _, op := range ops {
		ctx.Events = append(ctx.Events, types.EventRecord{OpType: op, Timestamp: ctx.ConnectedAt})
	}
	return &EvaluateInput{Ctx: ctx, Baseline: NewBaselineStore()}
}

// Every factor is tested independently with both anomalous and legitimate
// evidence. A zero score with adequate data must retain coverage.
func TestProductionFactorTriggers(t *testing.T) {
	t.Run("off_hours_and_latest_event", func(t *testing.T) {
		input := inputFor("GET /ok")
		if OffHoursFactor(input).Score != 0 {
			t.Fatal("daytime flagged")
		}
		input.Ctx.Events[0].Timestamp = input.Ctx.ConnectedAt.Add(13 * time.Hour)
		if f := OffHoursFactor(input); !f.Triggered || !f.Available {
			t.Fatalf("night event missed: %+v", f)
		}
	})
	t.Run("write_ratio_drift_and_normal", func(t *testing.T) {
		input := inputFor("PUT /x", "PUT /y")
		for i := 0; i < 10; i++ {
			input.Baseline.Update(&types.ConnectionSummary{DeviceUUID: "device", ConnectedAt: input.Ctx.ConnectedAt, TotalEvents: 5, WriteRatio: 0.1})
		}
		if f := WriteRatioFactor(input); !f.Triggered || f.Score != 0.8 {
			t.Fatalf("drift missed: %+v", f)
		}
		input.Ctx.Events = []types.EventRecord{{OpType: "GET /ok"}}
		if f := WriteRatioFactor(input); f.Score != 0 || !f.Available {
			t.Fatalf("normal coverage incorrect: %+v", f)
		}
	})
	t.Run("delete_method_not_path_substring", func(t *testing.T) {
		if f := BulkDeleteFactor(inputFor("GET /delete", "GET /image.delete")); f.Score != 0 {
			t.Fatalf("path misclassified: %+v", f)
		}
		if f := BulkDeleteFactor(inputFor("DELETE /x", "DELETE /y", "DELETE /z")); !f.Triggered {
			t.Fatal("delete trigger missed")
		}
		if f := BulkDeleteFactor(inputFor("")); f.Score != 0 {
			t.Fatal("empty operation flagged")
		}
	})
	t.Run("trusted_login_results_and_reset", func(t *testing.T) {
		if f := BruteForceFactor(inputFor("POST /login_failed")); f.Available || f.Score != 0 {
			t.Fatal("request inferred as authentication failure")
		}
		if f := BruteForceFactor(inputFor("login_failed", "login_failed", "login_failed")); !f.Triggered {
			t.Fatal("login trigger missed")
		}
		if f := BruteForceFactor(inputFor("login_failed", "login_failed", "login_failed", "login_succeeded")); f.Score != 0 || !f.Available {
			t.Fatal("successful authentication failed to reset")
		}
	})
	t.Run("frequency_constant_baseline_and_normal", func(t *testing.T) {
		input := inputFor("GET /x")
		for i := 0; i < 20; i++ {
			input.Baseline.Update(&types.ConnectionSummary{DeviceUUID: "device", ConnectedAt: input.Ctx.ConnectedAt, TotalEvents: 5, WriteRatio: 0.2})
		}
		if f := FrequencyAnomalyFactor(input); f.Triggered || !f.Available {
			t.Fatalf("small active window flagged: %+v", f)
		}
		for i := 0; i < 100; i++ {
			input.Ctx.Events = append(input.Ctx.Events, types.EventRecord{OpType: "GET /x", Timestamp: input.Ctx.ConnectedAt})
		}
		if f := FrequencyAnomalyFactor(input); !f.Triggered {
			t.Fatal("constant-baseline spike missed")
		}
	})
	t.Run("unknown_and_known_device", func(t *testing.T) {
		input := inputFor("GET /x")
		input.Profile = &portrait.UserProfile{TotalConnections: 20, KnownDevices: []string{"other"}}
		if !DeviceTrustFactor(input).Triggered {
			t.Fatal("new device missed")
		}
		input.Profile.KnownDevices = []string{"device"}
		if DeviceTrustFactor(input).Score != 0 {
			t.Fatal("known device flagged")
		}
	})
	t.Run("history_violations_and_clean_history", func(t *testing.T) {
		input := inputFor("GET /x")
		input.Profile = &portrait.UserProfile{TotalConnections: 10, AlertCount: 8}
		if !HistoryViolationFactor(input).Triggered {
			t.Fatal("history trigger missed")
		}
		input.Profile.AlertCount = 0
		if f := HistoryViolationFactor(input); f.Score != 0 || !f.Available {
			t.Fatal("clean history coverage lost")
		}
	})
}

func TestProductionDecisionBoundaries(t *testing.T) {
	e := NewDefaultEngine(nil)
	for _, tc := range []struct {
		score float64
		want  types.Action
	}{{0.299, types.ALLOW}, {0.3, types.AUDIT}, {0.599, types.AUDIT}, {0.6, types.ALERT}, {0.799, types.ALERT}, {0.8, types.BLOCK}, {1, types.BLOCK}} {
		if got := e.decide("device", &RiskAssessment{RiskScore: tc.score, Confidence: 1, Effective: tc.score}, types.L0); got.Action != tc.want {
			t.Errorf("score=%f got=%s want=%s", tc.score, got.Action, tc.want)
		}
	}
	if got := e.decide("device", &RiskAssessment{Effective: 0.55}, types.L2); got.Action != types.ALERT {
		t.Fatalf("L2 not amplified: %s", got.Action)
	}
	if got := e.decide("device", &RiskAssessment{Effective: 0.55}, types.L3); got.Action != types.BLOCK {
		t.Fatalf("L3 not amplified: %s", got.Action)
	}
}

func TestProductionSoftAlertReachableWithShortHistory(t *testing.T) {
	e, store := newTestEngine(t)
	input := inputFor("DELETE /a", "DELETE /b")
	for i := 0; i < 40; i++ {
		input.Ctx.Events = append(input.Ctx.Events, types.EventRecord{OpType: "PUT /x", Timestamp: input.Ctx.ConnectedAt.Add(13 * time.Hour)})
	}
	for i := 0; i < 50; i++ {
		e.UpdateBaseline(&types.ConnectionSummary{DeviceUUID: "device", ConnectedAt: input.Ctx.ConnectedAt, TotalEvents: 5, WriteRatio: 0.1})
	}
	if err := store.UpsertProfile(&portrait.UserProfile{UserID: "user", TotalConnections: 150, TrustedConnections: 50, AlertCount: 100, KnownDevices: []string{"other"}}); err != nil {
		t.Fatal(err)
	}
	// Ten retained summaries do not cap the trusted cumulative sample count.
	history := make([]*types.ConnectionSummary, 10)
	for i := range history {
		history[i] = &types.ConnectionSummary{DeviceUUID: "device"}
	}
	assessment := e.Assess(input.Ctx, history, types.L3)
	if assessment.DataPoints != 50 {
		t.Fatalf("sample count capped: %+v", assessment)
	}
	if got := e.Evaluate(input.Ctx, history, types.L3); got.Action != types.ALERT || got.RuleID != "V2_ENGINE" {
		t.Fatalf("soft alert unreachable: %+v assessment=%+v", got, assessment)
	}
}

func TestProductionHardRulesCanBeTunedAndLearningRejectsAlerts(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.DeleteThreshold = 0
	e := NewEngine(cfg, nil)
	input := inputFor("DELETE /1", "DELETE /2", "DELETE /3")
	if d := e.Evaluate(input.Ctx, nil, types.L0); d.RuleID == "HARD_BULK_DELETE" {
		t.Fatal("disabled hard rule still active")
	}
	e.ObserveConnection(&types.ConnectionSummary{DeviceUUID: "device", TotalEvents: 100, FlagsTriggered: []string{"alert"}})
	if e.Baseline().GetBaseline("device") != nil {
		t.Fatal("alert contaminated baseline")
	}
	input = inputFor("login_failed", "login_failed", "login_failed", "login_failed", "login_failed", "login_succeeded")
	if d := e.Evaluate(input.Ctx, nil, types.L0); d.RuleID == "HARD_BRUTE_FORCE" {
		t.Fatal("success failed to reset hard rule")
	}
}

func TestProductionConfigValidationAndConfidence(t *testing.T) {
	for _, mutate := range []func(*EngineConfig){
		func(c *EngineConfig) { c.Decision.AuditThreshold = math.NaN() },
		func(c *EngineConfig) { c.Decision.AlertThreshold = 0.9; c.Decision.BlockThreshold = 0.8 },
		func(c *EngineConfig) { c.Decision.FullConfidenceAt = 3 },
		func(c *EngineConfig) { c.Decision.FalsePositiveCost = 0 },
		func(c *EngineConfig) { c.Factors[0].Weight = -1 },
		func(c *EngineConfig) { c.Factors[0].Name = "typo" },
		func(c *EngineConfig) { c.Factors = append(c.Factors, c.Factors[0]) },
		func(c *EngineConfig) { c.DeleteThreshold = -1 },
	} {
		cfg := DefaultEngineConfig()
		mutate(&cfg)
		if ValidateConfig(cfg) == nil {
			t.Fatalf("invalid configuration accepted: %+v", cfg)
		}
	}
	cc := NewConfidenceCalculator(3, 50)
	if cc.Compute(50, 1) != 1 || cc.Compute(50, 0) != 0 {
		t.Fatal("confidence endpoints incorrect")
	}
	previous := 0.0
	for i := 0; i <= 100; i++ {
		v := cc.Compute(i, 1)
		if v < previous || math.IsNaN(v) {
			t.Fatal("confidence not monotone/finite")
		}
		previous = v
	}
}

func TestProductionAdditionalFactorAndPolicyEdges(t *testing.T) {
	if f := BruteForceFactor(inputFor("login_failed", "login_failed", "login_failed", "login_failed", "login_failed")); f.Score != 1 {
		t.Fatal("maximum login risk missed")
	}
	if f := BruteForceFactor(inputFor("login_failed")); f.Score != 0 {
		t.Fatal("single login failure overclassified")
	}
	input := inputFor()
	if WriteRatioFactor(input).Available {
		t.Fatal("missing operations treated as valid write evidence")
	}
	if FrequencyAnomalyFactor(input).Available {
		t.Fatal("missing baseline treated as valid frequency evidence")
	}
	input.Profile = &portrait.UserProfile{TotalConnections: 10, AlertCount: 3}
	if HistoryViolationFactor(input).Score != 0.5 {
		t.Fatal("moderate history branch missed")
	}
	input.Profile = &portrait.UserProfile{TotalConnections: 2, KnownDevices: []string{"device"}}
	if DeviceTrustFactor(input).Score != 0.3 {
		t.Fatal("limited history branch missed")
	}
	if !OffHoursFactor(&EvaluateInput{Ctx: &types.ConnectionContext{}}).Available {
		t.Fatal("fallback time branch unavailable")
	}
	baseline := NewBaselineStore()
	baseline.Update(nil)
	baseline.Update(&types.ConnectionSummary{DeviceUUID: "device"})
	if baseline.GetBaseline("device") != nil {
		t.Fatal("empty connection trained baseline")
	}
	if anomalies, score := baseline.DetectAnomalies("device", -1, 10, 0); len(anomalies) != 0 || score != 0 {
		t.Fatal("invalid time detected as attack")
	}
	cfg := DefaultEngineConfig()
	for i := range cfg.Factors {
		cfg.Factors[i].Enable = false
	}
	engine := NewEngine(cfg, nil)
	assessment := engine.Assess(inputFor("GET /ok").Ctx, nil, types.L0)
	if assessment.RiskScore != 0 || assessment.Confidence != 0 {
		t.Fatalf("disabled factors contributed risk: %+v", assessment)
	}
	cfg = DefaultEngineConfig()
	cfg.Decision.FalsePositiveCost = 100
	engine = NewEngine(cfg, nil)
	if d := engine.decide("device", &RiskAssessment{Effective: 0.8}, types.L0); d.Action != types.ALERT {
		t.Fatal("cost-sensitive BLOCK branch ignored policy")
	}
}
