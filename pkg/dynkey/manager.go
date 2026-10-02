package dynkey

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	// ConnectionAuthVersion identifies the canonical Mode1/Mode2 connection
	// proof format. Increment it only when the signed transcript changes.
	ConnectionAuthVersion uint32 = 1
	ConnectionAuthMode           = "dynamic_key"
	NonceSize                    = 32
)

// ConnectionFacts are the immutable facts authenticated before a gRPC data
// plane connection is admitted. TargetAddr is deliberately included: a proof
// issued for one upstream cannot be replayed to request another upstream.
type ConnectionFacts struct {
	UserID     string
	DeviceUUID string
	IP         string
	OSType     string
	Timestamp  int64
	Protocol   string
	TargetAddr string
}

// Config 动态密钥配置
type Config struct {
	Enabled          bool   `yaml:"enabled"`
	RotationSeconds  int    `yaml:"rotation_seconds"`
	ToleranceBuckets int    `yaml:"tolerance_buckets"`
	MasterSecretEnv  string `yaml:"master_secret_env"`
}

// Manager 动态密钥管理器
// 负责 session_key 推导、令牌验证和 nonce 防重放
type Manager struct {
	mu           sync.RWMutex
	masterSecret []byte
	rotationSec  int
	tolerance    int
	nonceCache   *NonceCache
	nonceTTL     time.Duration
}

// NewManager 创建动态密钥管理器
// masterSecret 从环境变量读取，环境变量名由 cfg.MasterSecretEnv 指定
func NewManager(cfg Config) (*Manager, error) {
	if cfg.MasterSecretEnv == "" {
		cfg.MasterSecretEnv = "THRESHOLD_MASTER_SECRET"
	}
	secret := os.Getenv(cfg.MasterSecretEnv)
	if secret == "" {
		return nil, fmt.Errorf("dynkey: environment variable %q is empty or not set", cfg.MasterSecretEnv)
	}

	rotationSec := cfg.RotationSeconds
	if rotationSec <= 0 {
		rotationSec = 60
	}

	tolerance := cfg.ToleranceBuckets
	if tolerance <= 0 {
		tolerance = 1
	}

	// nonce 缓存 TTL：覆盖 (tolerance*2+1) 个桶的时间，再乘以 2 确保安全裕量
	nonceTTL := time.Duration(rotationSec*(tolerance*2+1)*2) * time.Second
	cache := NewNonceCache(nonceTTL)
	cache.StartCleaner(nonceTTL / 4) // 清理间隔 = TTL / 4

	return &Manager{
		masterSecret: []byte(secret),
		rotationSec:  rotationSec,
		tolerance:    tolerance,
		nonceCache:   cache,
		nonceTTL:     nonceTTL,
	}, nil
}

// NewManagerWithSecret 使用指定的 master_secret 创建管理器（用于测试）
func NewManagerWithSecret(secret string, rotationSec, tolerance int) *Manager {
	if rotationSec <= 0 {
		rotationSec = 60
	}
	if tolerance <= 0 {
		tolerance = 1
	}

	nonceTTL := time.Duration(rotationSec*(tolerance*2+1)*2) * time.Second
	cache := NewNonceCache(nonceTTL)
	cache.StartCleaner(nonceTTL / 4)

	return &Manager{
		masterSecret: []byte(secret),
		rotationSec:  rotationSec,
		tolerance:    tolerance,
		nonceCache:   cache,
		nonceTTL:     nonceTTL,
	}
}

// DeriveKey 计算指定时间桶的 session_key
// session_key = HMAC-SHA256(master_secret, device_uuid ":" time_bucket)
func (m *Manager) DeriveKey(deviceUUID string, timeBucket int64) []byte {
	payload := fmt.Sprintf("%s:%d", deviceUUID, timeBucket)
	mac := hmac.New(sha256.New, m.masterSecret)
	mac.Write([]byte(payload))
	return mac.Sum(nil) // 32 bytes
}

// CurrentBucket 获取当前时间桶
func (m *Manager) CurrentBucket() int64 {
	m.mu.RLock()
	rotationSec := m.rotationSec
	m.mu.RUnlock()
	return time.Now().Unix() / int64(rotationSec)
}

// Verify 验证动态令牌
// 检查当前桶和前后 tolerance 个桶的 session_key，
// 同时验证 nonce 防重放
func (m *Manager) Verify(deviceUUID string, nonce []byte, token []byte) bool {
	if len(nonce) == 0 || len(token) != sha256.Size {
		return false
	}
	if !m.verifyMAC(deviceUUID, nonce, token) {
		return false
	}
	// Consume the nonce only after authenticating it. An unauthenticated caller
	// must not be able to poison the replay cache with a guessed nonce.
	return m.nonceCache.CheckAndAdd(nonce)
}

// SignConnection creates a fresh proof for a Mode1/Mode2 ConnectionInit.
// TLS protects the proof in transit; the HMAC supplies client authentication.
func (m *Manager) SignConnection(facts ConnectionFacts) (nonce, token []byte, err error) {
	nonce = make([]byte, NonceSize)
	if _, err = rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("dynkey: generate nonce: %w", err)
	}
	key := m.DeriveKey(facts.DeviceUUID, m.CurrentBucket())
	mac := hmac.New(sha256.New, key)
	mac.Write(connectionTranscript(facts, nonce))
	return nonce, mac.Sum(nil), nil
}

// VerifyConnection verifies freshness, transcript integrity and one-time nonce
// use. It accepts adjacent buckets according to the configured clock-skew
// tolerance, but never accepts an arbitrarily old signed timestamp.
func (m *Manager) VerifyConnection(facts ConnectionFacts, nonce, token []byte) bool {
	if len(nonce) != NonceSize || len(token) != sha256.Size || !m.timestampFresh(facts.Timestamp) {
		return false
	}
	if !m.verifyMAC(facts.DeviceUUID, connectionTranscript(facts, nonce), token) {
		return false
	}
	return m.nonceCache.CheckAndAdd(nonce)
}

func (m *Manager) timestampFresh(timestampMillis int64) bool {
	if timestampMillis <= 0 {
		return false
	}
	m.mu.RLock()
	window := time.Duration(m.rotationSec*(m.tolerance+1)) * time.Second
	m.mu.RUnlock()
	delta := time.Since(time.UnixMilli(timestampMillis))
	return delta <= window && delta >= -window
}

func (m *Manager) verifyMAC(deviceUUID string, message, token []byte) bool {
	m.mu.RLock()
	rotationSec := m.rotationSec
	tolerance := m.tolerance
	current := time.Now().Unix() / int64(rotationSec)
	m.mu.RUnlock()
	for i := -int64(tolerance); i <= int64(tolerance); i++ {
		key := m.DeriveKey(deviceUUID, current+i)
		expected := hmac.New(sha256.New, key)
		expected.Write(message)
		if hmac.Equal(expected.Sum(nil), token) {
			return true
		}
	}
	return false
}

// connectionTranscript is length-prefixed rather than delimiter-separated so
// values containing ':' or newlines cannot create ambiguous signed messages.
func connectionTranscript(facts ConnectionFacts, nonce []byte) []byte {
	var out bytes.Buffer
	out.WriteString("threshold/mode12/connection/v1")
	for _, value := range []string{facts.UserID, facts.DeviceUUID, facts.IP, facts.OSType, facts.Protocol, facts.TargetAddr} {
		_ = binary.Write(&out, binary.BigEndian, uint32(len(value)))
		out.WriteString(value)
	}
	_ = binary.Write(&out, binary.BigEndian, facts.Timestamp)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(nonce)))
	out.Write(nonce)
	return out.Bytes()
}

// RotationSeconds 返回轮换周期
func (m *Manager) RotationSeconds() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.rotationSec
}

// ToleranceBuckets 返回容忍桶数
func (m *Manager) ToleranceBuckets() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tolerance
}

// Stop 停止 nonce 缓存清理协程
func (m *Manager) Stop() {
	m.nonceCache.Stop()
}

// ============================================================
// Reload 支持
// ============================================================

// DynKeyReloadConfig 动态重载配置
// 只允许修改 rotation_seconds 和 tolerance_buckets
// master_secret 不允许热修改（安全考虑，需重启）
type DynKeyReloadConfig struct {
	RotationSeconds  *int `yaml:"rotation_seconds"`
	ToleranceBuckets *int `yaml:"tolerance_buckets"`
}

// Reload 热加载动态密钥参数
// master_secret 不可热改（需重启），rotation/tolerance 可热改
func (m *Manager) Reload(cfg DynKeyReloadConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	rotationSec := m.rotationSec
	tolerance := m.tolerance
	if cfg.RotationSeconds != nil {
		if *cfg.RotationSeconds <= 0 {
			return fmt.Errorf("dynkey: rotation_seconds must be positive")
		}
		rotationSec = *cfg.RotationSeconds
	}
	if cfg.ToleranceBuckets != nil {
		if *cfg.ToleranceBuckets < 0 {
			return fmt.Errorf("dynkey: tolerance_buckets must not be negative")
		}
		tolerance = *cfg.ToleranceBuckets
	}
	newTTL := time.Duration(rotationSec*(tolerance*2+1)*2) * time.Second
	if newTTL > m.nonceTTL {
		return fmt.Errorf("dynkey: reload would expand anti-replay window from %s to %s; restart required", m.nonceTTL, newTTL)
	}
	m.rotationSec = rotationSec
	m.tolerance = tolerance
	return nil
}

// Reloadable 实现 reload.Reloadable 接口
func (m *Manager) ReloadFromInterface(cfg interface{}) error {
	if cfg == nil {
		return nil // nil 表示无变更
	}
	dynCfg, ok := cfg.(DynKeyReloadConfig)
	if !ok {
		return fmt.Errorf("dynkey: invalid config type %T", cfg)
	}
	return m.Reload(dynCfg)
}

// Name 实现 reload.Reloadable 接口
func (m *Manager) ReloadName() string { return "dynamic_key" }
