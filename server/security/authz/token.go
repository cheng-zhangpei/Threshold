package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// ============================================================
// 2.2 跨应用 Token（HMAC-SHA256）
// ============================================================

type CrossAppClaims struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Path      string `json:"path"`
	Method    string `json:"method"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
}

type TokenManager struct {
	secret []byte
}

func NewTokenManager(secret string) *TokenManager {
	return &TokenManager{secret: []byte(secret)}
}

// Issue 签发跨应用 Token
// token 格式: hex(json_payload).hmac_signature
func (tm *TokenManager) Issue(claims CrossAppClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal claims: %w", err)
	}

	mac := hmac.New(sha256.New, tm.secret)
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))

	return hex.EncodeToString(payload) + "." + sig, nil
}

// Validate 校验跨应用 Token
// 验证签名 + 过期时间 + from/to/path/method 匹配
func (tm *TokenManager) Validate(token string, from, to, path, method string) (bool, error) {
	if token == "" {
		return false, fmt.Errorf("empty token")
	}

	// 拆分 token: 从右往左找最后一个 '.'
	dotIdx := -1
	for i := len(token) - 1; i >= 0; i-- {
		if token[i] == '.' {
			dotIdx = i
			break
		}
	}
	if dotIdx < 0 {
		return false, fmt.Errorf("invalid token format: missing separator")
	}

	payloadHex := token[:dotIdx]
	sigHex := token[dotIdx+1:]

	if payloadHex == "" || sigHex == "" {
		return false, fmt.Errorf("invalid token format: empty payload or signature")
	}

	// 解码 payload
	payload, err := hex.DecodeString(payloadHex)
	if err != nil {
		return false, fmt.Errorf("invalid payload encoding: %w", err)
	}

	// 验证签名
	mac := hmac.New(sha256.New, tm.secret)
	mac.Write(payload)
	expectedSig := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(sigHex), []byte(expectedSig)) {
		return false, fmt.Errorf("signature mismatch")
	}

	// 解析 claims
	var claims CrossAppClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false, fmt.Errorf("unmarshal claims: %w", err)
	}

	// 检查过期
	if claims.ExpiresAt > 0 && time.Now().Unix() > claims.ExpiresAt {
		return false, fmt.Errorf("token expired")
	}

	// 检查 from/to 匹配
	if claims.From != from || claims.To != to {
		return false, fmt.Errorf("from/to mismatch: token=(%s→%s) request=(%s→%s)",
			claims.From, claims.To, from, to)
	}

	// 检查 method（token 中 method 为空则跳过）
	if claims.Method != "" && claims.Method != method {
		return false, fmt.Errorf("method mismatch: token=%s request=%s", claims.Method, method)
	}

	// 检查 path
	if claims.Path != "" && claims.Path != path {
		return false, fmt.Errorf("path mismatch: token=%s request=%s", claims.Path, path)
	}

	return true, nil
}
