package authz

import "testing"

// ============================================================
// NewWhitelist 测试
// ============================================================

func TestNewWhitelist_DefaultDeny(t *testing.T) {
	w := NewWhitelist(nil)
	if w.Policy() != "deny" {
		t.Errorf("default policy = %q, want deny", w.Policy())
	}
}

func TestNewWhitelist_CustomPolicy(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{DefaultPolicy: "allow"})
	if w.Policy() != "allow" {
		t.Errorf("policy = %q, want allow", w.Policy())
	}
}

// ============================================================
// Check 测试
// ============================================================

func TestCheck_MatchRule(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/notify"}, Method: "POST", TokenTTL: "5m"},
		},
	})

	allowed, ttl := w.Check("app-a", "app-b", "/api/b/notify", "POST")
	if !allowed {
		t.Error("should be allowed")
	}
	if ttl != "5m" {
		t.Errorf("ttl = %q, want 5m", ttl)
	}
}

func TestCheck_MethodMismatch(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/notify"}, Method: "POST"},
		},
	})

	allowed, _ := w.Check("app-a", "app-b", "/api/b/notify", "GET")
	if allowed {
		t.Error("method mismatch should be denied")
	}
}

func TestCheck_PathMismatch(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/notify"}, Method: "POST"},
		},
	})

	allowed, _ := w.Check("app-a", "/api/b/other", "app-b", "POST")
	if allowed {
		t.Error("path mismatch should be denied")
	}
}

func TestCheck_FromMismatch(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/*"}},
		},
	})

	allowed, _ := w.Check("app-x", "app-b", "/anything", "GET")
	if allowed {
		t.Error("from mismatch should be denied")
	}
}

func TestCheck_NoMatch_DefaultDeny(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{DefaultPolicy: "deny"})

	allowed, _ := w.Check("app-a", "app-b", "/api", "GET")
	if allowed {
		t.Error("no rules + deny policy should deny")
	}
}

func TestCheck_NoMatch_DefaultAllow(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{DefaultPolicy: "allow"})

	allowed, _ := w.Check("app-a", "app-b", "/api", "GET")
	if !allowed {
		t.Error("no rules + allow policy should allow")
	}
}

func TestCheck_WildcardPath(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"*"}},
		},
	})

	allowed, _ := w.Check("app-a", "app-b", "/any/path", "GET")
	if !allowed {
		t.Error("wildcard path should match anything")
	}
}

func TestCheck_PrefixPath(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/*"}},
		},
	})

	tests := []struct {
		path string
		want bool
	}{
		{"/api/b/notify", true},
		{"/api/b/", true},
		{"/api/b", false},
		{"/api/other", false},
	}
	for _, tt := range tests {
		allowed, _ := w.Check("app-a", "app-b", tt.path, "GET")
		if allowed != tt.want {
			t.Errorf("path %q: allowed=%v, want %v", tt.path, allowed, tt.want)
		}
	}
}

func TestCheck_EmptyMethod_SkipsCheck(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/*"}, Method: ""},
		},
	})

	// method 为空的规则应该匹配任何 method
	allowed, _ := w.Check("app-a", "app-b", "/x", "DELETE")
	if !allowed {
		t.Error("empty method rule should match any method")
	}
}

func TestCheck_MultipleRules(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/notify"}, Method: "POST"},
			{From: "app-a", To: "app-b", Paths: []string{"/api/b/status"}, Method: "GET"},
		},
	})

	allowed1, _ := w.Check("app-a", "app-b", "/api/b/notify", "POST")
	allowed2, _ := w.Check("app-a", "app-b", "/api/b/status", "GET")
	allowed3, _ := w.Check("app-a", "app-b", "/api/b/other", "GET")

	if !allowed1 {
		t.Error("rule 1 should match")
	}
	if !allowed2 {
		t.Error("rule 2 should match")
	}
	if allowed3 {
		t.Error("no matching rule should deny")
	}
}

// ============================================================
// Rules / Policy
// ============================================================

func TestRules_ReturnsSnapshot(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{
		Whitelist: []CrossAppRule{
			{From: "a", To: "b", Paths: []string{"/*"}},
		},
	})

	rules := w.Rules()
	if len(rules) != 1 {
		t.Errorf("rules count = %d, want 1", len(rules))
	}
}

// ============================================================
// Reload 测试
// ============================================================

func TestReload_Valid(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{DefaultPolicy: "deny"})

	newCfg := &AuthzConfig{
		DefaultPolicy: "allow",
		Whitelist: []CrossAppRule{
			{From: "x", To: "y", Paths: []string{"/*"}},
		},
	}
	if err := w.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if w.Policy() != "allow" {
		t.Errorf("after reload: policy = %q", w.Policy())
	}
	if len(w.Rules()) != 1 {
		t.Errorf("after reload: rules count = %d", len(w.Rules()))
	}
}

func TestReload_Nil(t *testing.T) {
	w := NewWhitelist(nil)
	if err := w.Reload(nil); err == nil {
		t.Error("nil reload should fail")
	}
}

func TestReload_InvalidPolicy(t *testing.T) {
	w := NewWhitelist(nil)
	if err := w.Reload(&AuthzConfig{DefaultPolicy: "invalid"}); err == nil {
		t.Error("invalid policy should fail")
	}
}

func TestReload_InvalidRule(t *testing.T) {
	w := NewWhitelist(nil)
	if err := w.Reload(&AuthzConfig{
		Whitelist: []CrossAppRule{
			{From: "", To: "b", Paths: []string{"/*"}},
		},
	}); err == nil {
		t.Error("empty from should fail")
	}
}

func TestReload_InvalidPreservesOld(t *testing.T) {
	w := NewWhitelist(&AuthzConfig{DefaultPolicy: "deny"})

	w.Reload(&AuthzConfig{DefaultPolicy: "invalid"})
	if w.Policy() != "deny" {
		t.Error("invalid reload should preserve old config")
	}
}

// ============================================================
// ValidateAuthzConfig
// ============================================================

func TestValidateAuthzConfig_Valid(t *testing.T) {
	cfg := &AuthzConfig{
		DefaultPolicy: "deny",
		Whitelist: []CrossAppRule{
			{From: "a", To: "b", Paths: []string{"/*"}},
		},
	}
	if err := ValidateAuthzConfig(cfg); err != nil {
		t.Errorf("valid config: %v", err)
	}
}

func TestValidateAuthzConfig_InvalidPolicy(t *testing.T) {
	if err := ValidateAuthzConfig(&AuthzConfig{DefaultPolicy: "maybe"}); err == nil {
		t.Error("invalid policy should fail")
	}
}

func TestValidateAuthzConfig_EmptyFrom(t *testing.T) {
	if err := ValidateAuthzConfig(&AuthzConfig{
		Whitelist: []CrossAppRule{{From: "", To: "b", Paths: []string{"/*"}}},
	}); err == nil {
		t.Error("empty from should fail")
	}
}

func TestValidateAuthzConfig_EmptyTo(t *testing.T) {
	if err := ValidateAuthzConfig(&AuthzConfig{
		Whitelist: []CrossAppRule{{From: "a", To: "", Paths: []string{"/*"}}},
	}); err == nil {
		t.Error("empty to should fail")
	}
}

func TestValidateAuthzConfig_EmptyPaths(t *testing.T) {
	if err := ValidateAuthzConfig(&AuthzConfig{
		Whitelist: []CrossAppRule{{From: "a", To: "b", Paths: []string{}}},
	}); err == nil {
		t.Error("empty paths should fail")
	}
}

func TestValidateAuthzConfig_Nil(t *testing.T) {
	if err := ValidateAuthzConfig(nil); err != nil {
		t.Errorf("nil config: %v", err)
	}
}
