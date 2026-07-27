package upstream

import (
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================
// 1.2 按 upstream 分组的连接池
// ============================================================

const (
	defaultMaxPerHost      = 20
	defaultMinIdle         = 0
	defaultMaxLifetime     = 60 * time.Second
	defaultMaxIdle         = 5 * time.Minute
	defaultDialTimeout     = 5 * time.Second
	defaultJanitorInterval = 30 * time.Second
	// 空闲连接衰减配置
	defaultIdleCheckInterval = 20 * time.Millisecond // 扫描间隔
	defaultIdleThreshold     = 10                    // 空闲连接数阈值
	defaultIdleDecayCount    = 5                     // 连续超过阈值的次数后触发衰减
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
	mu          sync.RWMutex
	hosts       map[string]*hostPool
	cfg         *UpstreamConfig
	maxPerHost  int
	minIdle     int
	maxLifetime time.Duration
	maxIdle     time.Duration
	dialTimeout time.Duration
	dialFunc    func(addr string) (net.Conn, error)
	totalConns  int32 // atomic
	closed      int32 // atomic
	stopOnce    sync.Once
	stopCh      chan struct{}

	// 空闲连接衰减
	idleCheckInterval time.Duration
	idleThreshold     int // 空闲连接数阈值（per host）
	idleDecayCount    int // 连续超过阈值的次数后触发衰减
}

func NewPool(cfg *UpstreamConfig) *Pool {
	return &Pool{
		hosts:             make(map[string]*hostPool),
		cfg:               cfg,
		maxPerHost:        defaultMaxPerHost,
		minIdle:           defaultMinIdle,
		maxLifetime:       defaultMaxLifetime,
		maxIdle:           defaultMaxIdle,
		dialTimeout:       defaultDialTimeout,
		idleCheckInterval: defaultIdleCheckInterval,
		idleThreshold:     defaultIdleThreshold,
		idleDecayCount:    defaultIdleDecayCount,
		stopCh:            make(chan struct{}),
	}
}

// StartJanitor 启动后台清理协程（生命周期管理 + 空闲衰减）
func (p *Pool) StartJanitor() {
	go p.startJanitor()
}

// Warmup 预热指定 backend 的连接池
func (p *Pool) Warmup(backend string) error {
	if p.minIdle <= 0 {
		return nil
	}
	for i := 0; i < p.minIdle; i++ {
		if atomic.LoadInt32(&p.closed) == 1 {
			return fmt.Errorf("pool is closed")
		}
		conn, err := p.dial(backend)
		if err != nil {
			return fmt.Errorf("warmup %s: %w", backend, err)
		}
		p.Put(backend, conn)
	}
	return nil
}

// Get 从池中获取连接，或新建一个
func (p *Pool) Get(backend string) (net.Conn, error) {
	if atomic.LoadInt32(&p.closed) == 1 {
		return nil, fmt.Errorf("pool is closed")
	}

	hp := p.getHost(backend)
	hp.mu.Lock()

	for len(hp.conns) > 0 {
		pc := hp.conns[len(hp.conns)-1]
		hp.conns[len(hp.conns)-1] = nil
		hp.conns = hp.conns[:len(hp.conns)-1]
		hp.mu.Unlock()

		if time.Since(pc.created) > p.maxLifetime {
			p.closeConn(pc)
			return p.dial(backend)
		}
		if time.Since(pc.lastUsed) > p.maxIdle {
			p.closeConn(pc)
			return p.dial(backend)
		}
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
		created:  time.Now(),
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

// Stats 返回池状态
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

	var conn net.Conn
	var err error

	if p.dialFunc != nil {
		conn, err = p.dialFunc(backend)
	} else {
		conn, err = net.DialTimeout("tcp", backend, p.dialTimeout)
	}

	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", backend, err)
	}
	atomic.AddInt32(&p.totalConns, 1)
	return conn, nil
}

func (p *Pool) isAlive(conn net.Conn) bool {
	conn.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	conn.SetReadDeadline(time.Time{})

	if err == nil {
		return true
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return true
	}
	return false
}

func (p *Pool) closeConn(pc *poolConn) {
	if pc.conn != nil {
		if tc, ok := pc.conn.(*net.TCPConn); ok {
			tc.CloseWrite()
			io.Copy(io.Discard, tc)
		}
		pc.conn.Close()
		atomic.AddInt32(&p.totalConns, -1)
	}
}

// ============================================================
// 后台清理：生命周期管理 + 空闲衰减
// ============================================================

func (p *Pool) startJanitor() {
	// 生命周期清理（低频）
	lifecycleTicker := time.NewTicker(defaultJanitorInterval)
	defer lifecycleTicker.Stop()

	// 空闲衰减扫描（高频）
	idleTicker := time.NewTicker(p.idleCheckInterval)
	defer idleTicker.Stop()

	// 每个 host 连续超阈值的计数器
	decayCounters := make(map[string]int)

	for {
		select {
		case <-p.stopCh:
			return

		case <-lifecycleTicker.C:
			p.cleanup()

		case <-idleTicker.C:
			p.idleDecayScan(decayCounters)
		}
	}
}

// cleanup 清理过期和空闲连接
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
		for i := len(alive); i < len(hp.conns); i++ {
			hp.conns[i] = nil
		}
		hp.conns = alive
		hp.mu.Unlock()
	}
}

// idleDecayScan 空闲连接衰减扫描
// 逻辑：每个 idleCheckInterval 扫描一次，如果某 host 的空闲连接数
// 连续 idleDecayCount 次超过 idleThreshold，则将空闲连接减半。
// 这样可以在负载下降时逐步释放资源，避免一次性释放太多导致抖动。
func (p *Pool) idleDecayScan(decayCounters map[string]int) {
	p.mu.RLock()
	hosts := make(map[string]*hostPool, len(p.hosts))
	for k, v := range p.hosts {
		hosts[k] = v
	}
	p.mu.RUnlock()

	for backend, hp := range hosts {
		hp.mu.Lock()
		idleCount := len(hp.conns)

		if idleCount > p.idleThreshold {
			decayCounters[backend]++
			if decayCounters[backend] >= p.idleDecayCount {
				// 衰减：保留一半，关闭另一半
				keep := idleCount / 2
				if keep < p.minIdle {
					keep = p.minIdle
				}
				for i := keep; i < len(hp.conns); i++ {
					if hp.conns[i] != nil {
						p.closeConn(hp.conns[i])
						hp.conns[i] = nil
					}
				}
				hp.conns = hp.conns[:keep]
				decayCounters[backend] = 0
				log.Printf("[pool] idle decay: %s %d → %d conns", backend, idleCount, keep)
			}
		} else {
			// 未超阈值，重置计数器
			decayCounters[backend] = 0
		}
		hp.mu.Unlock()
	}
}
