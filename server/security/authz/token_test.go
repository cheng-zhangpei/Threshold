package authz

import (
	"testing"
	"time"
)

// ============================================================
// Issue + Validate 基本流程
// ============================================================

func TestIssueAndValidate_Basic(t *testing.T) {
	tm := NewTokenManager("test-secret")

	claims := CrossAppClaims{
		From:      "app-a",
		To:        "app-b",
		Path:      "/api/b/notify",
		Method:    "POST",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
	}

	token, err := tm.Issue(claims)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if token == "" {
		t.Fatal("token should not be empty")
	}

	ok, err := tm.Validate(token, "app-a", "app-b", "/api/b/notify", "POST")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !ok {
		t.Error("valid token should pass")
	}
}

func TestIssueAndValidate_NoExpiry(t *testing.T) {
	tm := NewTokenManager("secret")

	claims := CrossAppClaims{
		From: "a", To: "b", Path: "/x", Method: "GET",
		IssuedAt: time.Now().Unix(),
		// ExpiresAt = 0, 不过期
	}

	token, err := tm.Issue(claims)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	ok, err := tm.Validate(token, "a", "b", "/x", "GET")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !ok {
		t.Error("no-expiry token should pass")
	}
}

// ============================================================
// 签名校验
// ============================================================

func TestValidate_WrongSecret(t *testing.T) {
	tm1 := NewTokenManager("secret-1")
	tm2 := NewTokenManager("secret-2")

	claims := CrossAppClaims{
		From: "a", To: "b", Path: "/x",
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
	}

	token, _ := tm1.Issue(claims)

	ok, err := tm2.Validate(token, "a", "b", "/x", "GET")
	if ok {
		t.Error("wrong secret should fail")
	}
	if err == nil {
		t.Error("should return error for wrong secret")
	}
}

func TestValidate_TamperedPayload(t *testing.T) {
	tm := NewTokenManager("secret")

	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	// 篡改 token 的 payload 部分
	tampered := "deadbeef" + token[len("deadbeef"):]

	ok, err := tm.Validate(tampered, "a", "b", "/x", "GET")
	if ok {
		t.Error("tampered token should fail")
	}
	if err == nil {
		t.Error("should return error for tampered token")
	}
}

func TestValidate_TamperedSignature(t *testing.T) {
	tm := NewTokenManager("secret")

	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	// 找到最后一个 '.'，篡改签名
	dotIdx := -1
	for i := len(token) - 1; i >= 0; i-- {
		if token[i] == '.' {
			dotIdx = i
			break
		}
	}
	tampered := token[:dotIdx+1] + "0000000000000000000000000000000000000000000000000000000000000000"

	ok, err := tm.Validate(tampered, "a", "b", "/x", "GET")
	if ok {
		t.Error("tampered sig should fail")
	}
	if err == nil {
		t.Error("should return error")
	}
}

// ============================================================
// 过期
// ============================================================

func TestValidate_Expired(t *testing.T) {
	tm := NewTokenManager("secret")

	claims := CrossAppClaims{
		From: "a", To: "b", Path: "/x",
		IssuedAt:  time.Now().Add(-10 * time.Minute).Unix(),
		ExpiresAt: time.Now().Add(-1 * time.Minute).Unix(), // 已过期
	}

	token, _ := tm.Issue(claims)

	ok, err := tm.Validate(token, "a", "b", "/x", "GET")
	if ok {
		t.Error("expired token should fail")
	}
	if err == nil {
		t.Error("should return error for expired token")
	}
}

// ============================================================
// from/to/path/method 不匹配
// ============================================================

func TestValidate_FromMismatch(t *testing.T) {
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	ok, err := tm.Validate(token, "WRONG", "b", "/x", "GET")
	if ok {
		t.Error("from mismatch should fail")
	}
	if err == nil {
		t.Error("should return error")
	}
}

func TestValidate_ToMismatch(t *testing.T) {
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	ok, _ := tm.Validate(token, "a", "WRONG", "/x", "GET")
	if ok {
		t.Error("to mismatch should fail")
	}
}

func TestValidate_PathMismatch(t *testing.T) {
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	ok, _ := tm.Validate(token, "a", "b", "/other", "GET")
	if ok {
		t.Error("path mismatch should fail")
	}
}

func TestValidate_MethodMismatch(t *testing.T) {
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", Method: "POST", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	ok, _ := tm.Validate(token, "a", "b", "/x", "GET")
	if ok {
		t.Error("method mismatch should fail")
	}
}

func TestValidate_EmptyMethod_SkipsCheck(t *testing.T) {
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", Method: "", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	ok, _ := tm.Validate(token, "a", "b", "/x", "DELETE")
	if !ok {
		t.Error("empty method in token should skip method check")
	}
}

func TestValidate_EmptyPath_SkipsCheck(t *testing.T) {
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
	token, _ := tm.Issue(claims)

	ok, _ := tm.Validate(token, "a", "b", "/anything", "GET")
	if !ok {
		t.Error("empty path in token should skip path check")
	}
}

// ============================================================
// 边界情况
// ============================================================

func TestValidate_EmptyToken(t *testing.T) {
	tm := NewTokenManager("secret")
	ok, err := tm.Validate("", "a", "b", "/x", "GET")
	if ok {
		t.Error("empty token should fail")
	}
	if err == nil {
		t.Error("should return error")
	}
}

func TestValidate_NoSeparator(t *testing.T) {
	tm := NewTokenManager("secret")
	ok, err := tm.Validate("noseparatorhere", "a", "b", "/x", "GET")
	if ok {
		t.Error("no separator should fail")
	}
	if err == nil {
		t.Error("should return error")
	}
}

func TestValidate_InvalidHex(t *testing.T) {
	tm := NewTokenManager("secret")
	ok, err := tm.Validate("zzzzzz.abcdef", "a", "b", "/x", "GET")
	if ok {
		t.Error("invalid hex should fail")
	}
	if err == nil {
		t.Error("should return error")
	}
}

func TestIssue_Deterministic(t *testing.T) {
	// 同样的 claims + secret 应该产生同样的 token
	tm := NewTokenManager("secret")
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", IssuedAt: 12345, ExpiresAt: 99999}

	token1, _ := tm.Issue(claims)
	token2, _ := tm.Issue(claims)

	if token1 != token2 {
		t.Error("same claims should produce same token")
	}
}

func TestIssue_DifferentSecrets(t *testing.T) {
	claims := CrossAppClaims{From: "a", To: "b", Path: "/x", IssuedAt: 12345, ExpiresAt: 99999}

	tm1 := NewTokenManager("secret-1")
	tm2 := NewTokenManager("secret-2")

	token1, _ := tm1.Issue(claims)
	token2, _ := tm2.Issue(claims)

	if token1 == token2 {
		t.Error("different secrets should produce different tokens")
	}
}
