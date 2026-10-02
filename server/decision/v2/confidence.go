package v2

import "math"

// ConfidenceCalculator 计算决策置信度
//
// 置信度反映的是「我们对风险评估结果有多大把握」
// 数据量越少，置信度越低，决策越保守（倾向 AUDIT 而非 BLOCK）
//
// 两个维度：可信累计连接样本数，以及启用因子中可评估的比例。
// 这是启发式证据充分度，不是经统计校准的恶意概率。
type ConfidenceCalculator struct {
	minDataPoints    int
	fullConfidenceAt int
}

func NewConfidenceCalculator(minDataPoints, fullConfidenceAt int) *ConfidenceCalculator {
	return &ConfidenceCalculator{
		minDataPoints:    minDataPoints,
		fullConfidenceAt: fullConfidenceAt,
	}
}

// Compute 计算置信度
// dataPoints: 历史连接数
// factorCoverage: 有足够数据评估的因子比例 (0.0-1.0)
func (cc *ConfidenceCalculator) Compute(dataPoints int, factorCoverage float64) float64 {
	if dataPoints == 0 {
		return 0.1 * math.Max(0, math.Min(1, factorCoverage))
	}

	// 数据量置信度：有界分段线性校准，在 fullConfidenceAt 达到 1。
	dataConfidence := sigmoid(float64(dataPoints), float64(cc.minDataPoints), float64(cc.fullConfidenceAt))

	// 综合置信度 = 数据量置信度 * 因子覆盖度
	// 不为未知因子伪造覆盖度。
	factorCoverage = math.Max(0, math.Min(1, factorCoverage))

	confidence := dataConfidence * factorCoverage

	// 无覆盖为零，上限 1.0。
	return math.Max(0.0, math.Min(1.0, confidence))
}

// sigmoid retains its legacy name for source compatibility. The bounded linear
// calibration reaches 0.1 at low and exactly 1 at high, making policy endpoints
// directly testable; this value is evidence confidence, not attack probability.
func sigmoid(x, low, high float64) float64 {
	if high <= low {
		return 0
	}
	if x >= high {
		return 1
	}
	if x <= low {
		return 0.1
	}
	return 0.1 + 0.9*(x-low)/(high-low)
}
