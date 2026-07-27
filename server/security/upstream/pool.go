package upstream

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================
// 1.2 按 upstream 分组的连接池
// ============================================================

const (
	defaultMaxPerHost  = 20
	defaultMaxLifetime = 60 * time.Second
	defaultMaxIdle     = 5 * time.Minute
	defaultDialTimeout = 5 * time.Second
	defaultJanitorInterval = 30 * time.Second
)

type poolConn struct {
	conn     net.Conn
	created  time.Time
	lastUsed time.Time
}

type hostPool struct {
	mu    sync.Mutex
	conns []*poolConn
}

type Pool struct {
	mu         sync.RWMutex
	hosts      map[string]*hostPool
	cfg        *UpstreamConfig
	maxPerHost int
	maxLifetime time.Duration
	maxIdle     time.Duration
	dialTimeout time.Duration
	totalConns int32 // atomic
closed     int32 // atomic
	stopOnce   sync.Once
	stopCh     chan struct{}
}

func NewPool(cfg *UpstreamConfig) *Pool {
	p := &Pool{
		hosts:       make(map[string]*hostPool),
		cfg:         cfg,
		maxPerHost:  defaultMaxPerHost,
		maxLifetime: defaultMaxLifetime,
		maxIdle:     defaultMaxIdle,
		dialTimeout: defaultDialTimeout,
		stopCh:      make(chan struct{}),
	}
	go p.startJanitor()
	return p
}

// Get 从池中获取连接，或新建一个
func (p *Pool) Get(backend string) (net.Conn, error) {
	if atomic.LoadInt32(&p.closed) == 1 {
		return nil, fmt.Errorf("pool is closed")
	}

	hp := p.getHost(backend)
	hp.mu.Lock()

	// LIFO：从栈顶取
	for len(hp.conns) > 0 {
		pc := hp.conns[len(hp.conns)-1]
		hp.conns[len(hp.conns)-1] = nil // 避免内存泄漏
		hp.conns = hp.conns[:len(hp.conns)-1]
		hp.mu.Unlock()

		// 检查生命周期
		if time.Since(pc.created) > p.maxLifetime {
			p.closeConn(pc)
			return p.dial(backend)
		}
		// 检查空闲时间
		if time.Since(pc.lastUsed) > p.maxIdle {
			p.closeConn(pc)
			return p.dial(backend)
		}
		// 探活：peek 检查连接是否仍然可用
		if !p.isAlive(pc.conn) {
			p.closeConn(pc)
			return p.dial(backend)
		}

		pc.lastUsed = time.Now()
		return pc.conn, nil
	}

	hp.mu.Unlock()
	return p.dial(backend)
}

// Put 放回连接到池中
func (p *Pool) Put(backend string, conn net.Conn) {
	if atomic.LoadInt32(&p.closed) == 1 {
		conn.Close()
		return
	}

	hp := p.getHost(backend)
	hp.mu.Lock()
	defer hp.mu.Unlock()

	if len(hp.conns) >= p.maxPerHost {
		p.closeConn(&poolConn{conn: conn})
		return
	}

	hp.conns = append(hp.conns, &poolConn{
		conn:     conn,
		created:  time.Now(), // TODO: 应保留原始 created，这里简化处理
		lastUsed: time.Now(),
	})
}

// Close 关闭池中所有连接
func (p *Pool) Close() {
	p.stopOnce.Do(func() {
		atomic.StoreInt32(&p.closed, 1)
		close(p.stopCh)
	})

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, hp := range p.hosts {
		hp.mu.Lock()
		for _, pc := range hp.conns {
			if pc.conn != nil {
				pc.conn.Close()
				atomic.AddInt32(&p.totalConns, -1)
			}
		}
		hp.conns = nil
		hp.mu.Unlock()
	}
	p.hosts = make(map[string]*hostPool)
}

// Stats 返回池状态（用于监控）
func (p *Pool) Stats() (totalConns int32, hostCount int) {
	totalConns = atomic.LoadInt32(&p.totalConns)
	p.mu.RLock()
	hostCount = len(p.hosts)
	p.mu.RUnlock()
	return
}

// ============================================================
// 内部方法
// ============================================================

func (p *Pool) getHost(backend string) *hostPool {
	p.mu.RLock()
	hp, ok := p.hosts[backend]
	p.mu.RUnlock()
	if ok {
		return hp
	}

	p.mu.Lock()
	hp, ok = p.hosts[backend]
	if !ok {
		hp = &hostPool{}
		p.hosts[backend] = hp
	}
	p.mu.Unlock()
	return hp
}

func (p *Pool) dial(backend string) (net.Conn, error) {
	if atomic.LoadInt32(&p.closed) == 1 {
		return nil, fmt.Errorf("pool is closed")
	}

	conn, err := net.DialTimeout("tcp", backend, p.dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", backend, err)
	}
	atomic.AddInt32(&p.totalConns, 1)
	return conn, nil
}

// isAlive 通过 peek 检查连接是否仍然可用
// 使用 deadline read 探测：设置极短超时，如果读到 EOF 说明连接已断
func (p *Pool) isAlive(conn net.Conn) bool {
	// 设置极短的读超时来 peek
	conn.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	conn.SetReadDeadline(time.Time{}) // 清除超时

	if err == nil {
		// 有数据到达，连接活跃（但数据被消费了，生产环境应使用 bufio.Reader.Peek）
		return true
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		// 超时 = 没有数据 = 连接可能仍然可用
		return true
	}
	// EOF 或其他错误 = 连接已断
	return false
}

func (p *Pool) closeConn(pc *poolConn) {
	if pc.conn != nil {
		if tc, ok := pc.conn.(*net.TCPConn); ok {
			// 尝试半关闭写端，让对端知道我们不再发送
			tc.CloseWrite()
			// 读取可能的剩余数据后关闭
			io.Copy(io.Discard, tc)
		}
		pc.conn.Close()
		atomic.AddInt32(&p.totalConns, -1)
	}
}

// startJanitor 后台清理过期连接
func (p *Pool) startJanitor() {
	ticker := time.NewTicker(defaultJanitorInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.cleanup()
		}
	}
}

// cleanup 清理所有过期和空闲连接
func (p *Pool) cleanup() {
	p.mu.RLock()
	hosts := make([]*hostPool, 0, len(p.hosts))
	for _, hp := range p.hosts {
		hosts = append(hosts, hp)
	}
	p.mu.RUnlock()

	for _, hp := range hosts {
		hp.mu.Lock()
		alive := hp.conns[:0]
		for _, pc := range hp.conns {
			if pc == nil || pc.conn == nil {
				continue
			}
			expired := time.Since(pc.created) > p.maxLifetime
			idle := time.Since(pc.lastUsed) > p.maxIdle
			if expired || idle || !p.isAlive(pc.conn) {
				p.closeConn(pc)
				continue
			}
			alive = append(alive, pc)
		}
		// 清理尾部残留指针
		for i := len(alive); i < len(hp.conns); i++ {
			hp.conns[i] = nil
		}
		hp.conns = alive
		hp.mu.Unlock()
	}
}
