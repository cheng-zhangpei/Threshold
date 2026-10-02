package v2

import (
	"fmt"
	"log"
	"math"

	"Threshold/pkg/types"
	"Threshold/server/portrait"
)

// Engine 三层决策引擎
//
// 架构：
//
//	Layer 1: Filter — 硬规则过滤（黑名单、暴力破解等确定性决策）
//	Layer 2: Score  — 风险因子评估 + 时序异常检测 → 加权风险分
//	Layer 3: Decide — 置信度加权 + 代价敏感阈值 → 最终决策
//
// 设计原则：
//   - Evaluate 不学习当前样本；只读画像与基线产生可解释的动作
//   - 异步 Analyzer 负责窗口、执行姿态与可信样本学习
//   - 因子权重、阈值、代价模型由启动 YAML 配置并校验
type Engine struct {
	cfg        EngineConfig
	factors    []FactorFunc
	baseline   *BaselineStore
	confidence *ConfidenceCalculator
	portrait   *portrait.Store
}

func NewEngine(cfg EngineConfig, portraitStore *portrait.Store) *Engine {
	return &Engine{
		cfg:        cfg,
		factors:    AllFactors(),
		baseline:   NewBaselineStore(),
		confidence: NewConfidenceCalculator(cfg.Decision.MinDataPoints, cfg.Decision.FullConfidenceAt),
		portrait:   portraitStore,
	}
}

func NewDefaultEngine(portraitStore *portrait.Store) *Engine {
	return NewEngine(DefaultEngineConfig(), portraitStore)
}

// Evaluate 三层决策入口
func (e *Engine) Evaluate(ctx *types.ConnectionContext, history []*types.ConnectionSummary, riskLevel types.RiskLevel) *types.Decision {
	var profile *portrait.UserProfile
	if e.portrait != nil {
		var err error
		profile, err = e.portrait.GetProfileChecked(ctx.UserID)
		if err != nil {
			return &types.Decision{Action: types.BLOCK_DEVICE, RuleID: "PORTRAIT_PROFILE_READ_FAILED", Reason: err.Error()}
		}
	}
	input := &EvaluateInput{
		Ctx: ctx, History: history, RiskLevel: riskLevel,
		Profile: profile, Baseline: e.baseline,
	}

	// Layer 1: 硬规则直接返回
	if hardDecision := e.filter(input); hardDecision != nil {
		return hardDecision
	}

	// Layer 2+3: 软评估 + 决策
	assessment := e.score(input)
	return e.decide(input.Ctx.DeviceUUID, assessment, riskLevel)
}

// Assess 执行 Layer 1 + Layer 2，返回完整评估（不含最终决策）
func (e *Engine) Assess(ctx *types.ConnectionContext, history []*types.ConnectionSummary, riskLevel types.RiskLevel) *RiskAssessment {
	var profile *portrait.UserProfile
	if e.portrait != nil {
		profile = e.portrait.GetProfile(ctx.UserID)
	}

	input := &EvaluateInput{
		Ctx:       ctx,
		History:   history,
		RiskLevel: riskLevel,
		Profile:   profile,
		Baseline:  e.baseline,
	}

	// ====== Layer 1: Filter (硬规则) ======
	if hardDecision := e.filter(input); hardDecision != nil {
		return &RiskAssessment{
			RiskScore:  1.0,
			Confidence: 1.0,
			Effective:  1.0,
			Anomalies:  []string{"hard_rule:" + hardDecision.RuleID},
		}
	}

	// ====== Layer 2: Score (风险因子 + 时序) ======
	return e.score(input)
}

// filter Layer 1: 硬规则过滤
// 命中即返回决策，未命中返回 nil
func (e *Engine) filter(input *EvaluateInput) *types.Decision {
	events := input.Ctx.EventsSnapshot()
	// R1: 设备黑名单
	if e.portrait != nil && e.portrait.IsBlacklisted(input.Ctx.DeviceUUID) {
		log.Printf("[FILTER] device blacklisted: uuid=%s", input.Ctx.DeviceUUID)
		return &types.Decision{
			Action: types.BLACKLIST_DEVICE,
			Reason: "device is blacklisted",
			RuleID: "HARD_BLACKLIST",
		}
	}

	// R2: 可信结果事件中的连续失败；成功事件重置计数。
	failCount := 0
	for _, ev := range events {
		if ev.OpType == "login_failed" {
			failCount++
		}
		if ev.OpType == "login_succeeded" {
			failCount = 0
		}
	}
	if e.cfg.LoginFailureThreshold > 0 && failCount >= e.cfg.LoginFailureThreshold {
		log.Printf("[FILTER] brute force: uuid=%s failures=%d", input.Ctx.DeviceUUID, failCount)
		return &types.Decision{
			Action: types.BLOCK_LOGIN,
			Reason: fmt.Sprintf("%d consecutive login failures", failCount),
			RuleID: "HARD_BRUTE_FORCE",
		}
	}

	// R3: 批量删除（>= 3）
	deleteCount := 0
	for _, ev := range events {
		if isDeleteEvent(ev.OpType) {
			deleteCount++
		}
	}
	if e.cfg.DeleteThreshold > 0 && deleteCount >= e.cfg.DeleteThreshold {
		log.Printf("[FILTER] bulk delete: uuid=%s count=%d", input.Ctx.DeviceUUID, deleteCount)
		return &types.Decision{
			Action: types.BLOCK_DEVICE,
			Reason: fmt.Sprintf("%d delete operations", deleteCount),
			RuleID: "HARD_BULK_DELETE",
		}
	}

	// R4: 连续违规（最近 3 次连接全部有告警）
	deviceHistory := make([]*types.ConnectionSummary, 0, len(input.History))
	for _, summary := range input.History {
		if summary.DeviceUUID == input.Ctx.DeviceUUID || summary.DeviceUUID == "" {
			deviceHistory = append(deviceHistory, summary)
		}
	}
	if len(deviceHistory) >= 3 {
		allFlagged := true
		for _, s := range deviceHistory[len(deviceHistory)-3:] {
			if len(s.FlagsTriggered) == 0 {
				allFlagged = false
				break
			}
		}
		if allFlagged {
			log.Printf("[FILTER] repeat offender: uuid=%s", input.Ctx.DeviceUUID)
			return &types.Decision{
				Action: types.BLACKLIST_DEVICE,
				Reason: "last 3 connections all triggered alerts",
				RuleID: "HARD_REPEAT_OFFENDER",
			}
		}
	}

	return nil
}

// score Layer 2: 风险因子评估 + 时序异常检测
func (e *Engine) score(input *EvaluateInput) *RiskAssessment {
	assessment := &RiskAssessment{
		DataPoints: 0,
	}
	// 置信度使用可信累计样本，不受最近历史窗口长度限制。
	if baseline := e.baseline.GetBaseline(input.Ctx.DeviceUUID); baseline != nil {
		assessment.DataPoints = baseline.TotalConnections
	}
	if input.Profile != nil && input.Profile.TrustedConnections > assessment.DataPoints {
		assessment.DataPoints = input.Profile.TrustedConnections
	}
	if assessment.DataPoints == 0 {
		for _, summary := range input.History {
			if len(summary.FlagsTriggered) == 0 && (summary.DeviceUUID == "" || summary.DeviceUUID == input.Ctx.DeviceUUID) {
				assessment.DataPoints++
			}
		}
	}

	totalWeight := 0.0
	weightedSum := 0.0
	coveredFactors := 0
	enabledFactors := 0

	for _, factorFn := range e.factors {
		f := factorFn(input)
		weight, enabled := e.factorPolicy(f.Name, f.Weight)
		if !enabled || weight <= 0 {
			continue
		}
		f.Weight = weight
		enabledFactors++
		f.Weighted = f.Score * weight
		assessment.Factors = append(assessment.Factors, f)
		totalWeight += f.Weight
		weightedSum += f.Weighted
		if f.Available {
			coveredFactors++
		}
	}

	// 归一化风险分
	if totalWeight > 0 {
		assessment.RiskScore = math.Min(weightedSum/totalWeight, 1.0)
	}

	// 时序异常仅由 frequency_anomaly 因子计权，避免同一证据重复加分。
	for _, factor := range assessment.Factors {
		if factor.Name == "frequency_anomaly" && factor.Triggered {
			assessment.Anomalies = append(assessment.Anomalies, factor.Detail)
		}
	}

	// 计算置信度
	factorCoverage := 0.0
	if enabledFactors > 0 {
		factorCoverage = float64(coveredFactors) / float64(enabledFactors)
	}
	assessment.Confidence = e.confidence.Compute(assessment.DataPoints, factorCoverage)

	// 有效风险分 = 风险分 * 置信度
	assessment.Effective = assessment.RiskScore * assessment.Confidence

	return assessment
}

// decide Layer 3: 代价敏感决策
func (e *Engine) decide(deviceUUID string, assessment *RiskAssessment, riskLevel types.RiskLevel) *types.Decision {
	d := e.cfg.Decision

	// 静态风险等级调制
	effectiveScore := assessment.Effective
	switch riskLevel {
	case types.L3:
		effectiveScore = math.Min(effectiveScore*1.5, 1.0)
	case types.L2:
		effectiveScore = math.Min(effectiveScore*1.2, 1.0)
	}

	// 代价敏感比较
	// 当有效风险分 > 阈值时，比较「放行的期望代价」vs「拦截的期望代价」
	// 期望漏放代价 = effectiveScore * FalseNegativeCost
	// 期望误拦代价 = (1 - effectiveScore) * FalsePositiveCost
	negCost := effectiveScore * d.FalseNegativeCost
	posCost := (1 - effectiveScore) * d.FalsePositiveCost

	decision := &types.Decision{RuleID: "V2_ENGINE"}

	// 确定性硬规则已过，这里是软决策
	if effectiveScore >= d.BlockThreshold && negCost > posCost {
		decision.Action = types.BLOCK
		decision.Reason = fmt.Sprintf("risk=%.2f confidence=%.2f effective=%.2f (block threshold=%.2f)",
			assessment.RiskScore, assessment.Confidence, effectiveScore, d.BlockThreshold)
	} else if effectiveScore >= d.AlertThreshold {
		decision.Action = types.ALERT
		decision.Reason = fmt.Sprintf("risk=%.2f confidence=%.2f effective=%.2f (alert threshold=%.2f)",
			assessment.RiskScore, assessment.Confidence, effectiveScore, d.AlertThreshold)
	} else if effectiveScore >= d.AuditThreshold {
		decision.Action = types.AUDIT
		decision.Reason = fmt.Sprintf("risk=%.2f confidence=%.2f effective=%.2f (audit threshold=%.2f)",
			assessment.RiskScore, assessment.Confidence, effectiveScore, d.AuditThreshold)
	} else {
		decision.Action = types.ALLOW
		decision.Reason = fmt.Sprintf("risk=%.2f confidence=%.2f effective=%.2f (below all thresholds)",
			assessment.RiskScore, assessment.Confidence, effectiveScore)
	}

	if decision.Action != types.ALLOW {
		log.Printf("[DECIDE] uuid=%s risk=%.3f conf=%.3f eff=%.3f action=%s reason=%s",
			deviceUUID, assessment.RiskScore, assessment.Confidence, effectiveScore,
			decision.Action, decision.Reason)
	}

	return decision
}

func (e *Engine) factorPolicy(name string, fallbackWeight float64) (float64, bool) {
	for _, fc := range e.cfg.Factors {
		if fc.Name == name {
			return fc.Weight, fc.Enable
		}
	}
	return fallbackWeight, true
}

// Baseline 基线存储（供外部更新）
func (e *Engine) Baseline() *BaselineStore {
	return e.baseline
}

// UpdateBaseline 用连接摘要更新基线
func (e *Engine) UpdateBaseline(summary *types.ConnectionSummary) {
	e.baseline.Update(summary)
}

// ObserveConnection implements the common completed-connection observer.
func (e *Engine) ObserveConnection(summary *types.ConnectionSummary) {
	// 告警证据不能被重新学习为正常习惯。
	if len(summary.FlagsTriggered) == 0 {
		e.UpdateBaseline(summary)
	}
}
