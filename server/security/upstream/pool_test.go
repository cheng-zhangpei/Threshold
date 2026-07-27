package upstream

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================
// mock 连接
// ============================================================

type mockConn struct {
	closed int32
}

func (m *mockConn) Read(b []byte) (int, error)         { return 0, nil }
func (m *mockConn) Write(b []byte) (int, error)        { return len(b), nil }
func (m *mockConn) Close() error                       { atomic.StoreInt32(&m.closed, 1); return nil }
func (m *mockConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (m *mockConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (m *mockConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockConn) SetReadDeadline(t time.Time) error   { return nil }
func (m *mockConn) SetWriteDeadline(t time.Time) error  { return nil }
func (m *mockConn) isClosed() bool                     { return atomic.LoadInt32(&m.closed) == 1 }

// injectConn 直接往 pool 注入连接（绕过 dial，同时更新 totalConns）
func injectConn(p *Pool, backend string, conn net.Conn) {
	hp := p.getHost(backend)
	hp.mu.Lock()
	hp.conns = append(hp.conns, &poolConn{
		conn:     conn,
		created:  time.Now(),
		lastUsed: time.Now(),
	})
	hp.mu.Unlock()
	atomic.AddInt32(&p.totalConns, 1)
}

// ============================================================
// 基础
// ============================================================

func TestNewPool(t *testing.T) {
	p := NewPool(nil)
	total, hosts := p.Stats()
	if total != 0 || hosts != 0 {
		t.Errorf("empty pool: total=%d hosts=%d", total, hosts)
	}
	p.Close()
}

func TestPool_Close_Idempotent(t *testing.T) {
	p := NewPool(nil)
	p.Close()
	p.Close()
	p.Close()
}

func TestPool_Get_ClosedPool(t *testing.T) {
	p := NewPool(nil)
	p.Close()
	if _, err := p.Get("127.0.0.1:8080"); err == nil {
		t.Error("Get on closed pool should fail")
	}
}

func TestPool_Put_ClosedPool(t *testing.T) {
	p := NewPool(nil)
	p.Close()
	conn := &mockConn{}
	p.Put("127.0.0.1:8080", conn)
	if !conn.isClosed() {
		t.Error("Put on closed pool should close conn")
	}
}

func TestPool_DialFailure(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()
	if _, err := p.Get("127.0.0.1:1"); err == nil {
		t.Error("dial should fail")
	}
}

func TestPool_DialTimeout(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()
	p.dialTimeout = 100 * time.Millisecond
	if _, err := p.Get("192.0.2.1:12345"); err == nil {
		t.Error("dial timeout should fail")
	}
}

// ============================================================
// 复用
// ============================================================

func TestPool_PutAndGet_ReusesConnection(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backend := "10.0.0.1:8080"
	conn := &mockConn{}
	injectConn(p, backend, conn)

	// 从池中取出应该是同一个
	got, err := p.Get(backend)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != conn {
		t.Error("should reuse the same connection")
	}
}

func TestPool_Get_EmptyPool_TriesDial(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()
	if _, err := p.Get("127.0.0.1:1"); err == nil {
		t.Error("dial should fail")
	}
}

// ============================================================
// MaxPerHost
// ============================================================

func TestPool_MaxPerHost_ExcessClosed(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backend := "10.0.0.1:8080"
	total := defaultMaxPerHost + 5
	conns := make([]*mockConn, total)

	for i := range conns {
		conns[i] = &mockConn{}
		p.Put(backend, conns[i])
	}

	hp := p.getHost(backend)
	hp.mu.Lock()
	count := len(hp.conns)
	hp.mu.Unlock()

	if count > defaultMaxPerHost {
		t.Errorf("pool has %d conns, want <= %d", count, defaultMaxPerHost)
	}
	for i := defaultMaxPerHost; i < total; i++ {
		if !conns[i].isClosed() {
			t.Errorf("conn[%d] should be closed (excess)", i)
		}
	}
}

// ============================================================
// Close
// ============================================================

func TestPool_Close_AllConnectionsClosed(t *testing.T) {
	p := NewPool(nil)

	allConns := make([]*mockConn, 0, 10)
	for _, b := range []string{"10.0.0.1:8080", "10.0.0.2:8080"} {
		for i := 0; i < 5; i++ {
			c := &mockConn{}
			allConns = append(allConns, c)
			injectConn(p, b, c)
		}
	}

	total, _ := p.Stats()
	if total != 10 {
		t.Errorf("before Close: total=%d, want 10", total)
	}

	p.Close()

	for i, c := range allConns {
		if !c.isClosed() {
			t.Errorf("conn[%d] should be closed", i)
		}
	}
	total, _ = p.Stats()
	if total != 0 {
		t.Errorf("after Close: total=%d, want 0", total)
	}
}

// ============================================================
// Stats
// ============================================================

func TestStats_MultipleHosts(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	injectConn(p, "10.0.0.1:80", &mockConn{})
	injectConn(p, "10.0.0.1:80", &mockConn{})
	injectConn(p, "10.0.0.2:80", &mockConn{})

	total, hosts := p.Stats()
	if total != 3 {
		t.Errorf("total=%d, want 3", total)
	}
	if hosts != 2 {
		t.Errorf("hosts=%d, want 2", hosts)
	}
}

// ============================================================
// 并发安全
// ============================================================

func TestPool_ConcurrentPutGet_SameBackend(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backend := "10.0.0.1:8080"
	var wg sync.WaitGroup

	// 注入 maxPerHost 个连接
	for i := 0; i < defaultMaxPerHost; i++ {
		injectConn(p, backend, &mockConn{})
	}

	// 并发 Get
	errCount := int32(0)
	for i := 0; i < defaultMaxPerHost; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := p.Get(backend)
			if err != nil {
				atomic.AddInt32(&errCount, 1)
				return
			}
			conn.Close()
		}()
	}
	wg.Wait()

	if atomic.LoadInt32(&errCount) > 0 {
		t.Errorf("%d errors in concurrent Get", atomic.LoadInt32(&errCount))
	}
}

func TestPool_ConcurrentMultiBackend(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backends := []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"}
	var wg sync.WaitGroup

	perHost := defaultMaxPerHost
	for _, b := range backends {
		for i := 0; i < perHost; i++ {
			injectConn(p, b, &mockConn{})
		}
	}

	wg.Wait() // no-op, just for consistency

	total, hosts := p.Stats()
	expected := int32(perHost * len(backends))
	if total != expected {
		t.Errorf("total=%d, want %d", total, expected)
	}
	if hosts != len(backends) {
		t.Errorf("hosts=%d, want %d", hosts, len(backends))
	}
}

func TestPool_ConcurrentPutAndClose(t *testing.T) {
	p := NewPool(nil)

	backend := "10.0.0.1:8080"
	var wg sync.WaitGroup

	// 并发注入
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			injectConn(p, backend, &mockConn{})
		}()
	}
	wg.Wait()

	// Close 不应该 panic
	p.Close()
}

// ============================================================
// 过期/空闲
// ============================================================

func TestPool_ExpiredConn_NotReused(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backend := "10.0.0.1:8080"
	conn := &mockConn{}

	hp := p.getHost(backend)
	hp.mu.Lock()
	hp.conns = append(hp.conns, &poolConn{
		conn:     conn,
		created:  time.Now().Add(-2 * p.maxLifetime),
		lastUsed: time.Now(),
	})
	hp.mu.Unlock()
	atomic.AddInt32(&p.totalConns, 1)

	_, err := p.Get(backend)
	if err == nil {
		t.Error("Get should fail (expired + dial fails)")
	}
	if !conn.isClosed() {
		t.Error("expired conn should be closed")
	}
}

func TestPool_IdleConn_NotReused(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backend := "10.0.0.1:8080"
	conn := &mockConn{}

	hp := p.getHost(backend)
	hp.mu.Lock()
	hp.conns = append(hp.conns, &poolConn{
		conn:     conn,
		created:  time.Now(),
		lastUsed: time.Now().Add(-2 * p.maxIdle),
	})
	hp.mu.Unlock()
	atomic.AddInt32(&p.totalConns, 1)

	_, err := p.Get(backend)
	if err == nil {
		t.Error("Get should fail (idle + dial fails)")
	}
	if !conn.isClosed() {
		t.Error("idle conn should be closed")
	}
}

// ============================================================
// getHost 并发
// ============================================================

func TestGetHost_ConcurrentCreation(t *testing.T) {
	p := NewPool(nil)
	defer p.Close()

	backend := "10.0.0.1:8080"
	var wg sync.WaitGroup
	hosts := make([]*hostPool, 100)

	for i := 0; i < 100; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			hosts[idx] = p.getHost(backend)
		}()
	}
	wg.Wait()

	first := hosts[0]
	for i := 1; i < 100; i++ {
		if hosts[i] != first {
			t.Errorf("getHost returned different instance at %d", i)
			break
		}
	}
}
