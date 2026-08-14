package dynkey

import (
	"sync"
	"time"
)

// NonceCache 防重放 nonce 缓存
// 使用 TTL 过期机制，后台清理协程定期删除过期条目
type NonceCache struct {
	mu     sync.RWMutex
	seen   map[[32]byte]time.Time
	ttl    time.Duration
	stopCh chan struct{}
}

// NewNonceCache 创建 nonce 缓存，ttl 为每个 nonce 的存活时间
func NewNonceCache(ttl time.Duration) *NonceCache {
	c := &NonceCache{
		seen:   make(map[[32]byte]time.Time),
		ttl:    ttl,
		stopCh: make(chan struct{}),
	}
	return c
}

// StartCleaner 启动后台清理协程，interval 为清理间隔
func (c *NonceCache) StartCleaner(interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				c.clean()
			case <-c.stopCh:
				return
			}
		}
	}()
}

// Stop 停止后台清理协程
func (c *NonceCache) Stop() {
	select {
	case <-c.stopCh:
		// 已关闭
	default:
		close(c.stopCh)
	}
}

// CheckAndAdd 原子性检查并添加 nonce
// 如果 nonce 不存在则添加并返回 true，已存在则返回 false
func (c *NonceCache) CheckAndAdd(nonce []byte) bool {
	if len(nonce) != 32 {
		return false
	}

	var key [32]byte
	copy(key[:], nonce)

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.seen[key]; exists {
		return false
	}

	c.seen[key] = time.Now()
	return true
}

// Has 检查 nonce 是否已存在（不添加）
func (c *NonceCache) Has(nonce []byte) bool {
	if len(nonce) != 32 {
		return false
	}

	var key [32]byte
	copy(key[:], nonce)

	c.mu.RLock()
	defer c.mu.RUnlock()

	_, exists := c.seen[key]
	return exists
}

// clean 删除所有过期条目
type nonceEntry struct {
	key [32]byte
}

func (c *NonceCache) clean() {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	for k, t := range c.seen {
		if now.Sub(t) > c.ttl {
			delete(c.seen, k)
		}
	}
}
