package tcplistener

import (
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================
// 令牌桶限流（Mode 3 专用，每客户端独立桶）
// 与 gRPC 层的 TokenBucket 逻辑一致，但独立实现避免循环依赖
// ============================================================

type TokenBucket struct {
	tokens     atomic.Int64
	maxTokens  int64
	refillRate int64 // tokens per second
	lastRefill atomic.Int64
	mu         sync.Mutex
}

func NewTokenBucket(ratePerSec int64, burst int64) *TokenBucket {
	tb := &TokenBucket{
		maxTokens:  burst,
		refillRate: ratePerSec,
	}
	tb.tokens.Store(burst)
	tb.lastRefill.Store(time.Now().UnixNano())
	return tb
}

func (tb *TokenBucket) Allow() bool {
	return tb.AllowN(1)
}

func (tb *TokenBucket) AllowN(n int64) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now().UnixNano()
	elapsed := now - tb.lastRefill.Load()
	tb.lastRefill.Store(now)

	// refill
	newTokens := tb.tokens.Load() + elapsed*tb.refillRate/1e9
	if newTokens > tb.maxTokens {
		newTokens = tb.maxTokens
	}
	tb.tokens.Store(newTokens)

	if tb.tokens.Load() >= n {
		tb.tokens.Add(-n)
		return true
	}
	return false
}

// ============================================================
// ClientRateLimiter: per-UUID 令牌桶管理
// ============================================================

type ClientRateLimiter struct {
	buckets sync.Map // uuid -> *TokenBucket
	rate    int64
	burst   int64
}

func NewClientRateLimiter(ratePerSec, burst int64) *ClientRateLimiter {
	return &ClientRateLimiter{
		rate:  ratePerSec,
		burst: burst,
	}
}

func (rl *ClientRateLimiter) Allow(uuid string) bool {
	if rl == nil {
		return true // 未启用限流
	}
	val, _ := rl.buckets.LoadOrStore(uuid, NewTokenBucket(rl.rate, rl.burst))
	return val.(*TokenBucket).Allow()
}

func (rl *ClientRateLimiter) Purge(uuid string) {
	if rl != nil {
		rl.buckets.Delete(uuid)
	}
}
