package upstream

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================
// 集成测试：需要真实 TCP 连接
// 运行: go test -v -count=1 -timeout=60s -run Integration ./server/security/upstream/
// ============================================================

// startEchoServer 启动 TCP echo 服务器
func startEchoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					c.Write(buf[:n])
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// startCloseOnReadServer 启动一个读一次就关闭连接的服务器（模拟后端重启）
func startCloseOnReadServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				buf := make([]byte, 4096)
				c.Read(buf)
				c.Close()
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// echoRoundTrip 一次完整的 write→read 验证
func echoRoundTrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q, want %q", buf, msg)
	}
}

// ============================================================

func TestIntegration_Pool_DialAndUse(t *testing.T) {
	addr, closeFn := startEchoServer(t)
	defer closeFn()

	p := NewPool(nil)
	defer p.Close()

	conn, err := p.Get(addr)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	msg := "hello threshold"
	echoRoundTrip(t, conn, msg)
	conn.Close()
}

func TestIntegration_Pool_Reuse(t *testing.T) {
	addr, closeFn := startEchoServer(t)
	defer closeFn()

	p := NewPool(nil)
	defer p.Close()

	// 第一次 Get + echo + Put
	conn1, err := p.Get(addr)
	if err != nil {
		t.Fatalf("Get 1: %v", err)
	}
	echoRoundTrip(t, conn1, "ping1")
	p.Put(addr, conn1)

	total1, _ := p.Stats()
	if total1 != 1 {
		t.Errorf("after Put: total=%d, want 1", total1)
	}

	// 第二次 Get 应该复用同一个连接
	conn2, err := p.Get(addr)
	if err != nil {
		t.Fatalf("Get 2: %v", err)
	}
	echoRoundTrip(t, conn2, "ping2")

	total2, _ := p.Stats()
	if total2 != 1 {
		t.Errorf("after reuse Get: total=%d, want 1", total2)
	}

	conn2.Close()
}

func TestIntegration_Pool_DeadConn_Detected(t *testing.T) {
	addr, closeFn := startCloseOnReadServer(t)
	defer closeFn()

	p := NewPool(nil)
	defer p.Close()

	conn, err := p.Get(addr)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	conn.Write([]byte("trigger close"))

	// 等服务端关闭连接
	time.Sleep(50 * time.Millisecond)
	p.Put(addr, conn)

	// Get 应该检测到死连接，尝试 dial 新连接
	// 服务端还在跑，所以 dial 成功但新连接也会被关闭
	conn2, err := p.Get(addr)
	if err != nil {
		t.Fatalf("Get after dead: %v", err)
	}
	conn2.Write([]byte("test"))
	conn2.Close()
}

func TestIntegration_Pool_Concurrent(t *testing.T) {
	addr, closeFn := startEchoServer(t)
	defer closeFn()

	p := NewPool(nil)
	defer p.Close()

	var wg sync.WaitGroup
	errCount := int32(0)
	n := 100

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			conn, err := p.Get(addr)
			if err != nil {
				atomic.AddInt32(&errCount, 1)
				return
			}

			msg := fmt.Sprintf("msg-%04d", id)
			if _, err := conn.Write([]byte(msg)); err != nil {
				conn.Close()
				atomic.AddInt32(&errCount, 1)
				return
			}

			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
				conn.Close()
				atomic.AddInt32(&errCount, 1)
				return
			}

			p.Put(addr, conn)
		}(i)
	}

	wg.Wait()

	if c := atomic.LoadInt32(&errCount); c > 0 {
		t.Errorf("%d/%d errors in concurrent test", c, n)
	}

	total, _ := p.Stats()
	t.Logf("final pool: total=%d (connections reused across %d requests)", total, n)
}

func TestIntegration_Pool_MultiHost(t *testing.T) {
	addr1, closeFn1 := startEchoServer(t)
	defer closeFn1()
	addr2, closeFn2 := startEchoServer(t)
	defer closeFn2()

	p := NewPool(nil)
	defer p.Close()

	var wg sync.WaitGroup
	errCount := int32(0)

	for i := 0; i < 50; i++ {
		wg.Add(1)
		addr := addr1
		if i%2 == 1 {
			addr = addr2
		}
		go func(a string, id int) {
			defer wg.Done()
			conn, err := p.Get(a)
			if err != nil {
				atomic.AddInt32(&errCount, 1)
				return
			}
			echoRoundTrip(t, conn, fmt.Sprintf("%d", id))
			p.Put(a, conn)
		}(addr, i)
	}

	wg.Wait()

	if c := atomic.LoadInt32(&errCount); c > 0 {
		t.Errorf("%d errors in multi-host test", c)
	}

	total, hosts := p.Stats()
	t.Logf("multi-host: total=%d hosts=%d", total, hosts)
	if hosts != 2 {
		t.Errorf("hosts=%d, want 2", hosts)
	}
}

func TestIntegration_Pool_MaxPerHost(t *testing.T) {
	addr, closeFn := startEchoServer(t)
	defer closeFn()

	p := NewPool(nil)
	defer p.Close()

	// Get 一个连接，echo 验证，Put 回去，重复 maxPerHost 次
	// 每次都应该复用同一个连接（totalConns 始终为 1）
	for i := 0; i < defaultMaxPerHost; i++ {
		conn, err := p.Get(addr)
		if err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
		echoRoundTrip(t, conn, fmt.Sprintf("round-%d", i))
		p.Put(addr, conn)
	}

	total, _ := p.Stats()
	t.Logf("after %d reuse cycles: total=%d", defaultMaxPerHost, total)
	if total != 1 {
		t.Errorf("expected 1 physical connection (reused), got %d", total)
	}

	// 验证 pool 中该 host 的连接数不超过 maxPerHost
	hp := p.getHost(addr)
	hp.mu.Lock()
	count := len(hp.conns)
	hp.mu.Unlock()
	if count > defaultMaxPerHost {
		t.Errorf("host pool has %d conns, want <= %d", count, defaultMaxPerHost)
	}
}

func TestIntegration_Pool_MaxPerHost_Parallel(t *testing.T) {
	// 多个并发连接同时活跃，验证池上限
	addr, closeFn := startEchoServer(t)
	defer closeFn()

	p := NewPool(nil)
	defer p.Close()

	n := defaultMaxPerHost * 2 // 并发数超过 maxPerHost
	var wg sync.WaitGroup
	errCount := int32(0)
	conns := make([]net.Conn, n)

	// 同时 Get n 个连接
	for i := 0; i < n; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			conn, err := p.Get(addr)
			if err != nil {
				atomic.AddInt32(&errCount, 1)
				return
			}
			conns[idx] = conn
		}()
	}
	wg.Wait()

	if c := atomic.LoadInt32(&errCount); c > 0 {
		t.Fatalf("%d errors during parallel Get", c)
	}

	total, _ := p.Stats()
	t.Logf("parallel Get: total=%d active conns", total)
	if total != int32(n) {
		t.Errorf("total=%d, want %d", total, n)
	}

	// Put 回去，验证 maxPerHost 限制
	for i := 0; i < n; i++ {
		if conns[i] != nil {
			p.Put(addr, conns[i])
		}
	}

	hp := p.getHost(addr)
	hp.mu.Lock()
	pooled := len(hp.conns)
	hp.mu.Unlock()

	t.Logf("after Put: %d pooled (maxPerHost=%d), total=%d", pooled, defaultMaxPerHost, total)
	if pooled > defaultMaxPerHost {
		t.Errorf("pooled=%d, want <= %d", pooled, defaultMaxPerHost)
	}
}

func TestIntegration_Pool_GracefulClose(t *testing.T) {
	addr, closeFn := startEchoServer(t)
	defer closeFn()

	p := NewPool(nil)

	for i := 0; i < 5; i++ {
		conn, err := p.Get(addr)
		if err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
		p.Put(addr, conn)
	}

	p.Close()

	if _, err := p.Get(addr); err == nil {
		t.Error("Get after Close should fail")
	}
}
