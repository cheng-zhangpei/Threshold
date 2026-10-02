package upstream

import (
	"net"
	"testing"
	"time"
)

// injectToCluster 直接往 PoolManager 的指定 app 集群池注入连接
func injectToCluster(pm *PoolManager, appID, backend string, conn *mockConn) {
	pm.mu.RLock()
	cp, ok := pm.clusters[appID]
	pm.mu.RUnlock()

	if ok {
		injectConn(cp.pool, backend, conn)
	} else {
		injectConn(pm.defaultCluster.pool, backend, conn)
	}
}

// ============================================================
// RoundRobinSelector
// ============================================================

func TestRoundRobinSelector_Empty(t *testing.T) {
	s := NewRoundRobinSelector(nil)
	if s.Next() != "" {
		t.Error("empty selector should return empty")
	}
}

func TestRoundRobinSelector_Single(t *testing.T) {
	s := NewRoundRobinSelector([]string{"10.0.1.1:8080"})
	for i := 0; i < 5; i++ {
		if got := s.Next(); got != "10.0.1.1:8080" {
			t.Errorf("round %d: got %q", i, got)
		}
	}
}

func TestRoundRobinSelector_RoundRobin(t *testing.T) {
	backends := []string{"a:80", "b:80", "c:80"}
	s := NewRoundRobinSelector(backends)

	expected := []string{"a:80", "b:80", "c:80", "a:80", "b:80", "c:80"}
	for i, want := range expected {
		got := s.Next()
		if got != want {
			t.Errorf("round %d: got %q, want %q", i, got, want)
		}
	}
}

func TestRoundRobinSelector_Backends(t *testing.T) {
	s := NewRoundRobinSelector([]string{"a:80", "b:80"})
	got := s.Backends()
	if len(got) != 2 {
		t.Errorf("Backends count = %d, want 2", len(got))
	}
}

// ============================================================
// PoolManager
// ============================================================

func TestNewPoolManager_NilConfig(t *testing.T) {
	pm := NewPoolManager(nil, nil)
	if pm == nil {
		t.Fatal("should not be nil")
	}
	pm.Close()
}

func TestNewPoolManager_WithApps(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	mgrCfg := &PoolManagerConfig{
		Apps: []AppPoolConfig{
			{AppID: "app-a", LocalAddr: "127.0.0.1:0", MaxPerHost: 10},
			{AppID: "app-b", LocalAddr: "127.0.0.2:0", MaxPerHost: 5},
		},
	}
	pm := NewPoolManager(mgrCfg, upstreamCfg)
	defer pm.Close()

	stats := pm.Stats()
	if len(stats) < 2 {
		t.Errorf("stats count = %d, want >= 2", len(stats))
	}
	if _, ok := stats["app-a"]; !ok {
		t.Error("app-a should be in stats")
	}
	if _, ok := stats["app-b"]; !ok {
		t.Error("app-b should be in stats")
	}
}

func TestPoolManager_Get_RoutesToCorrectCluster(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	pm := NewPoolManager(nil, upstreamCfg)
	defer pm.Close()

	injectToCluster(pm, "app-a", "10.0.1.10:8080", &mockConn{})

	conn, backend, err := pm.Get("app-a")
	if err != nil {
		t.Fatalf("Get app-a: %v", err)
	}
	if conn == nil {
		t.Fatal("conn should not be nil")
	}
	if backend != "10.0.1.10:8080" {
		t.Errorf("backend = %q, want 10.0.1.10:8080", backend)
	}
}

func TestPoolManager_Get_DialWithCustomDialFunc(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	pm := NewPoolManager(nil, upstreamCfg)
	defer pm.Close()

	called := false
	pm.mu.RLock()
	cp := pm.clusters["app-a"]
	pm.mu.RUnlock()
	cp.pool.dialFunc = func(addr string) (net.Conn, error) {
		called = true
		return &mockConn{}, nil
	}

	conn, _, err := pm.Get("app-a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !called {
		t.Error("custom dialFunc should be called")
	}
	if conn == nil {
		t.Fatal("conn should not be nil")
	}
}

func TestPoolManager_Close(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	pm := NewPoolManager(nil, upstreamCfg)

	mockA := &mockConn{}
	mockB := &mockConn{}
	injectToCluster(pm, "app-a", "10.0.1.10:8080", mockA)
	injectToCluster(pm, "app-b", "10.0.2.10:8080", mockB)

	pm.Close()

	if !mockA.isClosed() {
		t.Error("app-a conn should be closed")
	}
	if !mockB.isClosed() {
		t.Error("app-b conn should be closed")
	}
}

func TestPoolManager_Stats(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	mgrCfg := &PoolManagerConfig{
		Apps: []AppPoolConfig{
			{AppID: "app-a", LocalAddr: "10.0.1.1:0"},
		},
	}
	pm := NewPoolManager(mgrCfg, upstreamCfg)
	defer pm.Close()

	injectToCluster(pm, "app-a", "10.0.1.10:8080", &mockConn{})
	injectToCluster(pm, "app-a", "10.0.1.10:8080", &mockConn{})

	stats := pm.Stats()

	if stats["app-a"].TotalConns != 2 {
		t.Errorf("app-a total=%d, want 2", stats["app-a"].TotalConns)
	}
	if stats["app-a"].LocalAddr != "10.0.1.1:0" {
		t.Errorf("app-a localAddr=%q", stats["app-a"].LocalAddr)
	}
	if len(stats["app-a"].Backends) != 1 {
		t.Errorf("app-a backends count=%d, want 1", len(stats["app-a"].Backends))
	}
}

func TestPoolManager_PoolIsolation(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
			{ID: "app-b", Domains: []string{"b.example.com"}, Backends: []string{"10.0.2.10:8080"}},
		},
	}
	pm := NewPoolManager(nil, upstreamCfg)
	defer pm.Close()

	injectToCluster(pm, "app-a", "10.0.1.10:8080", &mockConn{})
	injectToCluster(pm, "app-a", "10.0.1.10:8080", &mockConn{})
	injectToCluster(pm, "app-b", "10.0.2.10:8080", &mockConn{})

	stats := pm.Stats()
	if stats["app-a"].TotalConns != 2 {
		t.Errorf("app-a total=%d, want 2", stats["app-a"].TotalConns)
	}
	if stats["app-b"].TotalConns != 1 {
		t.Errorf("app-b total=%d, want 1", stats["app-b"].TotalConns)
	}
}

func TestPoolManager_ConcurrentGetPut(t *testing.T) {
	upstreamCfg := &UpstreamConfig{
		Apps: []AppConfig{
			{ID: "app-a", Domains: []string{"a.example.com"}, Backends: []string{"10.0.1.10:8080"}},
		},
	}
	pm := NewPoolManager(nil, upstreamCfg)
	defer pm.Close()

	for i := 0; i < 20; i++ {
		injectToCluster(pm, "app-a", "10.0.1.10:8080", &mockConn{})
	}

	for i := 0; i < 20; i++ {
		conn, _, err := pm.Get("app-a")
		if err != nil {
			t.Errorf("Get %d: %v", i, err)
			continue
		}
		conn.Close()
	}
}

// ============================================================
// newBoundDialer
// ============================================================

func TestNewBoundDialer_ValidAddr(t *testing.T) {
	dialer := newBoundDialer("127.0.0.1:0")
	if dialer == nil {
		t.Fatal("dialer should not be nil")
	}
}

func TestNewBoundDialer_InvalidAddr(t *testing.T) {
	dialer := newBoundDialer("not-a-valid-addr")
	_, err := dialer("127.0.0.1:80")
	if err == nil {
		t.Error("invalid local addr should return error")
	}
}

func TestPoolManagerDialDedicatedEnforcesAppBackend(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	manager := NewPoolManager(nil, &UpstreamConfig{Apps: []AppConfig{{
		ID: "app-a", Backends: []string{listener.Addr().String()},
	}}})
	defer manager.Close()
	conn, err := manager.DialDedicated("app-a", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	select {
	case acceptedConn := <-accepted:
		_ = acceptedConn.Close()
	case <-time.After(time.Second):
		t.Fatal("dedicated connection was not accepted")
	}
	if _, err := manager.DialDedicated("app-a", "127.0.0.1:1", time.Second); err == nil {
		t.Fatal("target outside the App backend set was accepted")
	}
	if _, err := manager.DialDedicated("unknown", listener.Addr().String(), time.Second); err == nil {
		t.Fatal("unknown App was accepted")
	}
}
