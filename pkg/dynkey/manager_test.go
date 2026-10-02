package dynkey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"sync"
	"testing"
	"time"
)

// ============================================================
// 辅助函数
// ============================================================

func genNonce() []byte {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	return nonce
}

func computeToken(sessionKey, nonce []byte) []byte {
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write(nonce)
	return mac.Sum(nil)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ============================================================
// DeriveKey 测试
// ============================================================

func TestDeriveKey_Deterministic(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	key1 := m.DeriveKey("device-001", 1000)
	key2 := m.DeriveKey("device-001", 1000)
	if len(key1) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(key1))
	}
	if !bytesEqual(key1, key2) {
		t.Fatal("same input should produce same key")
	}
}

func TestDeriveKey_DifferentBucket(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	key1 := m.DeriveKey("device-001", 1000)
	key2 := m.DeriveKey("device-001", 1001)
	if bytesEqual(key1, key2) {
		t.Fatal("different buckets should produce different keys")
	}
}

func TestDeriveKey_DifferentUUID(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	key1 := m.DeriveKey("device-001", 1000)
	key2 := m.DeriveKey("device-002", 1000)
	if bytesEqual(key1, key2) {
		t.Fatal("different UUIDs should produce different keys")
	}
}

func TestDeriveKey_DifferentSecret(t *testing.T) {
	m1 := NewManagerWithSecret("secret-A", 60, 1)
	m2 := NewManagerWithSecret("secret-B", 60, 1)
	key1 := m1.DeriveKey("device-001", 1000)
	key2 := m2.DeriveKey("device-001", 1000)
	if bytesEqual(key1, key2) {
		t.Fatal("different secrets should produce different keys")
	}
}

// ============================================================
// Verify 测试
// ============================================================

func TestVerify_CorrectToken(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := genNonce()
	bucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", bucket)
	token := computeToken(sessionKey, nonce)
	if !m.Verify("device-001", nonce, token) {
		t.Fatal("valid token should be accepted")
	}
}

func TestConnectionProofBindsFactsAndRejectsReplay(t *testing.T) {
	signer := NewManagerWithSecret("mode2-shared-secret", 60, 1)
	verifier := NewManagerWithSecret("mode2-shared-secret", 60, 1)
	t.Cleanup(signer.Stop)
	t.Cleanup(verifier.Stop)

	facts := ConnectionFacts{
		UserID: "alice", DeviceUUID: "device-001", IP: "192.0.2.10",
		OSType: "linux", Timestamp: time.Now().UnixMilli(),
		Protocol: "tcp", TargetAddr: "app.example:443",
	}
	nonce, token, err := signer.SignConnection(facts)
	if err != nil {
		t.Fatal(err)
	}

	tampered := facts
	tampered.TargetAddr = "admin.example:443"
	if verifier.VerifyConnection(tampered, nonce, token) {
		t.Fatal("proof was accepted for a different target")
	}
	// A failed signature check must not consume the nonce.
	if !verifier.VerifyConnection(facts, nonce, token) {
		t.Fatal("valid proof was rejected after tampered attempt")
	}
	if verifier.VerifyConnection(facts, nonce, token) {
		t.Fatal("replayed proof was accepted")
	}
}

func TestConnectionProofRejectsWrongSecretAndStaleTimestamp(t *testing.T) {
	signer := NewManagerWithSecret("right-secret", 60, 1)
	wrongVerifier := NewManagerWithSecret("wrong-secret", 60, 1)
	t.Cleanup(signer.Stop)
	t.Cleanup(wrongVerifier.Stop)

	facts := ConnectionFacts{DeviceUUID: "device-001", Timestamp: time.Now().UnixMilli(), Protocol: "tcp", TargetAddr: "127.0.0.1:80"}
	nonce, token, err := signer.SignConnection(facts)
	if err != nil {
		t.Fatal(err)
	}
	if wrongVerifier.VerifyConnection(facts, nonce, token) {
		t.Fatal("proof signed by a different master secret was accepted")
	}

	stale := facts
	stale.Timestamp = time.Now().Add(-3 * time.Minute).UnixMilli()
	nonce, token, err = signer.SignConnection(stale)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewManagerWithSecret("right-secret", 60, 1)
	t.Cleanup(verifier.Stop)
	if verifier.VerifyConnection(stale, nonce, token) {
		t.Fatal("stale connection proof was accepted")
	}
}

func TestVerify_WrongToken(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := genNonce()
	wrongToken := make([]byte, 32)
	rand.Read(wrongToken)
	if m.Verify("device-001", nonce, wrongToken) {
		t.Fatal("wrong token should be rejected")
	}
}

func TestVerify_WrongUUID(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := genNonce()
	bucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", bucket)
	token := computeToken(sessionKey, nonce)
	if m.Verify("device-999", nonce, token) {
		t.Fatal("wrong UUID should be rejected")
	}
}

func TestVerify_ReplayNonce(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := genNonce()
	bucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", bucket)
	token := computeToken(sessionKey, nonce)
	if !m.Verify("device-001", nonce, token) {
		t.Fatal("first verify should pass")
	}
	if m.Verify("device-001", nonce, token) {
		t.Fatal("replayed nonce should be rejected")
	}
}

func TestVerify_ClockSkewTolerance(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 2) // tolerance=2
	nonce := genNonce()
	currentBucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", currentBucket-2)
	token := computeToken(sessionKey, nonce)
	if !m.Verify("device-001", nonce, token) {
		t.Fatal("within tolerance should be accepted")
	}
}

func TestVerify_ClockSkewBeyondTolerance(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1) // tolerance=1
	nonce := genNonce()
	currentBucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", currentBucket-3)
	token := computeToken(sessionKey, nonce)
	if m.Verify("device-001", nonce, token) {
		t.Fatal("beyond tolerance should be rejected")
	}
}

func TestVerify_TokenTooShort(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := genNonce()
	shortToken := make([]byte, 16)
	if m.Verify("device-001", nonce, shortToken) {
		t.Fatal("short token should be rejected")
	}
}

func TestVerify_TokenTooLong(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := genNonce()
	longToken := make([]byte, 64)
	rand.Read(longToken)
	if m.Verify("device-001", nonce, longToken) {
		t.Fatal("long token should be rejected")
	}
}

func TestVerify_EmptyNonce(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	bucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", bucket)
	token := computeToken(sessionKey, []byte{})
	if m.Verify("device-001", []byte{}, token) {
		t.Fatal("empty nonce should be rejected")
	}
}

func TestVerify_NonceTooShort(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	bucket := m.CurrentBucket()
	sessionKey := m.DeriveKey("device-001", bucket)
	token := computeToken(sessionKey, nonce)
	if m.Verify("device-001", nonce, token) {
		t.Fatal("short nonce should be rejected")
	}
}

// ============================================================
// NewManager (from env) 测试
// ============================================================

func TestNewManager_Success(t *testing.T) {
	os.Setenv("TEST_DYNKEY_SECRET", "my-secret")
	defer os.Unsetenv("TEST_DYNKEY_SECRET")

	m, err := NewManager(Config{
		Enabled:          true,
		RotationSeconds:  30,
		ToleranceBuckets: 2,
		MasterSecretEnv:  "TEST_DYNKEY_SECRET",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.RotationSeconds() != 30 {
		t.Fatalf("rotation: %d", m.RotationSeconds())
	}
	if m.ToleranceBuckets() != 2 {
		t.Fatalf("tolerance: %d", m.ToleranceBuckets())
	}
}

func TestNewManager_MissingEnv(t *testing.T) {
	os.Unsetenv("TEST_DYNKEY_MISSING")
	_, err := NewManager(Config{
		MasterSecretEnv: "TEST_DYNKEY_MISSING",
	})
	if err == nil {
		t.Fatal("expected error for missing env")
	}
}

func TestNewManager_DefaultRotation(t *testing.T) {
	os.Setenv("TEST_DYNKEY_DEFAULT", "secret")
	defer os.Unsetenv("TEST_DYNKEY_DEFAULT")

	m, err := NewManager(Config{
		MasterSecretEnv: "TEST_DYNKEY_DEFAULT",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.RotationSeconds() != 60 {
		t.Fatalf("expected default 60, got %d", m.RotationSeconds())
	}
}

// ============================================================
// CurrentBucket 测试
// ============================================================

func TestCurrentBucket(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 60, 1)
	expected := time.Now().Unix() / 60
	actual := m.CurrentBucket()
	if actual != expected {
		t.Fatalf("expected bucket %d, got %d", expected, actual)
	}
}

func TestCurrentBucket_DifferentRotation(t *testing.T) {
	m := NewManagerWithSecret("test-secret-12345", 30, 1)
	expected := time.Now().Unix() / 30
	actual := m.CurrentBucket()
	if actual != expected {
		t.Fatalf("expected bucket %d, got %d", expected, actual)
	}
}

// ============================================================
// NonceCache 测试
// ============================================================

func TestNonceCache_BasicFlow(t *testing.T) {
	cache := NewNonceCache(10 * time.Second)
	nonce := genNonce()
	if !cache.CheckAndAdd(nonce) {
		t.Fatal("first CheckAndAdd should return true")
	}
	if cache.CheckAndAdd(nonce) {
		t.Fatal("duplicate CheckAndAdd should return false")
	}
	if !cache.Has(nonce) {
		t.Fatal("Has should return true for existing nonce")
	}
}

func TestNonceCache_InvalidLength(t *testing.T) {
	cache := NewNonceCache(10 * time.Second)
	shortNonce := make([]byte, 16)
	if cache.CheckAndAdd(shortNonce) {
		t.Fatal("short nonce should be rejected")
	}
}

func TestNonceCache_DifferentNonces(t *testing.T) {
	cache := NewNonceCache(10 * time.Second)
	nonce1 := genNonce()
	nonce2 := genNonce()
	if !cache.CheckAndAdd(nonce1) {
		t.Fatal("first nonce should be accepted")
	}
	if !cache.CheckAndAdd(nonce2) {
		t.Fatal("second nonce should be accepted")
	}
}

func TestNonceCache_CleanExpired(t *testing.T) {
	cache := NewNonceCache(1 * time.Millisecond)
	nonce := genNonce()
	cache.CheckAndAdd(nonce)
	time.Sleep(10 * time.Millisecond)
	cache.clean()
	if cache.Has(nonce) {
		t.Fatal("expired nonce should be cleaned")
	}
}

// ============================================================
// 跨设备隔离测试
// ============================================================

func TestCrossDevice_Isolation(t *testing.T) {
	m := NewManagerWithSecret("shared-secret", 60, 1)

	// device-001 生成 token
	nonce1 := genNonce()
	bucket := m.CurrentBucket()
	sk1 := m.DeriveKey("device-001", bucket)
	token1 := computeToken(sk1, nonce1)

	// device-002 用 device-001 的 nonce+token 验证 → 应拒绝
	if m.Verify("device-002", nonce1, token1) {
		t.Fatal("cross-device token should be rejected")
	}
}

func TestCrossDevice_SameNonceDifferentDevice(t *testing.T) {
	m := NewManagerWithSecret("shared-secret", 60, 1)
	nonce := genNonce()
	bucket := m.CurrentBucket()

	sk1 := m.DeriveKey("device-001", bucket)
	token1 := computeToken(sk1, nonce)

	// device-001 验证通过
	if !m.Verify("device-001", nonce, token1) {
		t.Fatal("device-001 should accept")
	}

	// device-002 用同一个 nonce（已被 device-001 使用）→ 防重放拒绝
	sk2 := m.DeriveKey("device-002", bucket)
	token2 := computeToken(sk2, nonce)
	if m.Verify("device-002", nonce, token2) {
		t.Fatal("reused nonce should be rejected by anti-replay")
	}
}

// ============================================================
// Stop 测试
// ============================================================

func TestManager_Stop(t *testing.T) {
	m := NewManagerWithSecret("test-secret", 60, 1)
	// 应不 panic
	m.Stop()
	m.Stop() // 重复 Stop 应安全
}

func TestReloadRejectsInvalidOrExpandedReplayWindow(t *testing.T) {
	m := NewManagerWithSecret("test-secret", 60, 1)
	defer m.Stop()
	zero := 0
	if err := m.Reload(DynKeyReloadConfig{RotationSeconds: &zero}); err == nil {
		t.Fatal("zero rotation was accepted")
	}
	expanded := 2
	if err := m.Reload(DynKeyReloadConfig{ToleranceBuckets: &expanded}); err == nil {
		t.Fatal("expanded replay window was accepted without restart")
	}
	shorter := 30
	if err := m.Reload(DynKeyReloadConfig{RotationSeconds: &shorter}); err != nil {
		t.Fatalf("safe reload failed: %v", err)
	}
	if m.RotationSeconds() != 30 || m.ToleranceBuckets() != 1 {
		t.Fatalf("unexpected config after reload: rotation=%d tolerance=%d", m.RotationSeconds(), m.ToleranceBuckets())
	}
}

func TestReloadAndVerifyConcurrent(t *testing.T) {
	m := NewManagerWithSecret("test-secret", 60, 1)
	defer m.Stop()

	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				nonce := make([]byte, 32)
				nonce[0] = byte(worker + 1)
				nonce[1] = byte(i)
				bucket := m.CurrentBucket()
				token := computeToken(m.DeriveKey("device", bucket), nonce)
				_ = m.Verify("device", nonce, token)
			}
		}(worker)
	}
	for i := 0; i < 100; i++ {
		rotation := 30 + i%2
		if err := m.Reload(DynKeyReloadConfig{RotationSeconds: &rotation}); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}
