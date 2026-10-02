package v2

import (
	"fmt"
	"math"
)

// ValidateConfig rejects ambiguous or numerically invalid policies before any
// worker starts. A zero hard-rule threshold explicitly disables that rule.
func ValidateConfig(cfg EngineConfig) error {
	d := cfg.Decision
	finite := func(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }
	if !finite(d.AuditThreshold) || !finite(d.AlertThreshold) || !finite(d.BlockThreshold) || d.AuditThreshold <= 0 || d.AuditThreshold > d.AlertThreshold || d.AlertThreshold > d.BlockThreshold || d.BlockThreshold > 1 {
		return fmt.Errorf("portrait thresholds must satisfy 0 < audit <= alert <= block <= 1")
	}
	if !finite(d.FalsePositiveCost) || !finite(d.FalseNegativeCost) || d.FalsePositiveCost <= 0 || d.FalseNegativeCost <= 0 {
		return fmt.Errorf("portrait decision costs must be finite and positive")
	}
	if d.MinDataPoints < 1 || d.FullConfidenceAt <= d.MinDataPoints {
		return fmt.Errorf("portrait confidence requires 1 <= min_data_points < full_confidence_at")
	}
	if cfg.DeleteThreshold < 0 || cfg.LoginFailureThreshold < 0 {
		return fmt.Errorf("portrait hard-rule thresholds cannot be negative")
	}
	known := map[string]bool{"off_hours": true, "write_ratio": true, "bulk_delete": true, "brute_force": true, "frequency_anomaly": true, "device_trust": true, "history_violations": true}
	seen := map[string]bool{}
	for _, factor := range cfg.Factors {
		if !known[factor.Name] || seen[factor.Name] || !finite(factor.Weight) || factor.Weight < 0 {
			return fmt.Errorf("invalid or duplicate portrait factor %q", factor.Name)
		}
		seen[factor.Name] = true
	}
	return nil
}
