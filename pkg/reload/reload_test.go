package reload

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ============================================================
// 辅助：mock 模块
// ============================================================

type mockModule struct {
	name       string
	callCount  atomic.Int32
	shouldFail bool
	mu         sync.Mutex
	lastCfg    interface{}
}

func newMockModule(name string, shouldFail bool) *mockModule {
	return &mockModule{name: name, shouldFail: shouldFail}
}

func (m *mockModule) reload(cfg interface{}) error {
	m.callCount.Add(1)
	m.mu.Lock()
	m.lastCfg = cfg
	m.mu.Unlock()
	if m.shouldFail {
		return fmt.Errorf("%s: simulated failure", m.name)
	}
	return nil
}

func (m *mockModule) getCallCount() int {
	return int(m.callCount.Load())
}

func (m *mockModule) getLastCfg() interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastCfg
}

// ============================================================
// GlobalReloader 基础测试
// ============================================================

func TestNewGlobalReloader(t *testing.T) {
	gr := NewGlobalReloader("./config/server.yaml")
	if gr == nil {
		t.Fatal("GlobalReloader should not be nil")
	}
	if gr.Version() != 0 {
		t.Fatalf("initial version should be 0, got %d", gr.Version())
	}
	if gr.CfgPath() != "./config/server.yaml" {
		t.Fatalf("cfg path mismatch: %s", gr.CfgPath())
	}
}

func TestRegister(t *testing.T) {
	gr := NewGlobalReloader("")
	m := newMockModule("mod1", false)
	gr.Register("mod1", m.reload)

	// 注册后应该能重载
	report := gr.ReloadModules([]ModuleConfig{
		{Name: "mod1", Cfg: "test-value"},
	})

	if !report.AllOK {
		t.Fatal("reload should succeed")
	}
	if m.getCallCount() != 1 {
		t.Fatalf("expected 1 call, got %d", m.getCallCount())
	}
}

// ============================================================
// ReloadModules 测试
// ============================================================

func TestReloadModules_SingleModule(t *testing.T) {
	gr := NewGlobalReloader("")
	m := newMockModule("mod1", false)
	gr.Register("mod1", m.reload)

	report := gr.ReloadModules([]ModuleConfig{
		{Name: "mod1", Cfg: "value-1"},
	})

	if !report.AllOK {
		t.Fatal("should succeed")
	}
	if len(report.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(report.Results))
	}
	if report.Results[0].Module != "mod1" {
		t.Fatalf("module name: %s", report.Results[0].Module)
	}
	if report.Version != 1 {
		t.Fatalf("version should be 1, got %d", report.Version)
	}
}

func TestReloadModules_MultipleModules(t *testing.T) {
	gr := NewGlobalReloader("")
	m1 := newMockModule("mod1", false)
	m2 := newMockModule("mod2", false)
	m3 := newMockModule("mod3", false)

	gr.Register("mod1", m1.reload)
	gr.Register("mod2", m2.reload)
	gr.Register("mod3", m3.reload)

	report := gr.ReloadModules([]ModuleConfig{
		{Name: "mod1", Cfg: "v1"},
		{Name: "mod2", Cfg: "v2"},
		{Name: "mod3", Cfg: "v3"},
	})

	if !report.AllOK {
		t.Fatal("all should succeed")
	}
	if len(report.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(report.Results))
	}
	if m1.getCallCount() != 1 || m2.getCallCount() != 1 || m3.getCallCount() != 1 {
		t.Fatal("each module should be called once")
	}
}

func TestReloadModules_PartialFailure(t *testing.T) {
	gr := NewGlobalReloader("")
	m1 := newMockModule("mod1", false)
	m2 := newMockModule("mod2", true) // 失败
	m3 := newMockModule("mod3", false)

	gr.Register("mod1", m1.reload)
	gr.Register("mod2", m2.reload)
	gr.Register("mod3", m3.reload)

	report := gr.ReloadModules([]ModuleConfig{
		{Name: "mod1", Cfg: "v1"},
		{Name: "mod2", Cfg: "v2"},
		{Name: "mod3", Cfg: "v3"},
	})

	if report.AllOK {
		t.Fatal("should report failure")
	}
	if len(report.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(report.Results))
	}
	// mod1 和 mod3 应该成功，mod2 失败
	if !report.Results[0].Success {
		t.Fatal("mod1 should succeed")
	}
	if report.Results[1].Success {
		t.Fatal("mod2 should fail")
	}
	if !report.Results[2].Success {
		t.Fatal("mod3 should succeed")
	}
}

func TestReloadModules_UnregisteredModule(t *testing.T) {
	gr := NewGlobalReloader("")

	report := gr.ReloadModules([]ModuleConfig{
		{Name: "nonexistent", Cfg: nil},
	})

	if report.AllOK {
		t.Fatal("should fail for unregistered module")
	}
	if report.Results[0].Error == "" {
		t.Fatal("should have error message")
	}
}

func TestReloadModules_VersionIncrement(t *testing.T) {
	gr := NewGlobalReloader("")
	m := newMockModule("mod1", false)
	gr.Register("mod1", m.reload)

	for i := 0; i < 5; i++ {
		report := gr.ReloadModules([]ModuleConfig{
			{Name: "mod1", Cfg: i},
		})
		if report.Version != int64(i+1) {
			t.Fatalf("iteration %d: version should be %d, got %d", i, i+1, report.Version)
		}
	}

	if gr.Version() != 5 {
		t.Fatalf("final version should be 5, got %d", gr.Version())
	}
}

// ============================================================
// ReloadAll 测试
// ============================================================

func TestReloadAll(t *testing.T) {
	gr := NewGlobalReloader("")
	m1 := newMockModule("mod1", false)
	m2 := newMockModule("mod2", false)

	gr.Register("mod1", m1.reload)
	gr.Register("mod2", m2.reload)

	report, err := gr.ReloadAll()
	if err != nil {
		t.Fatalf("ReloadAll error: %v", err)
	}
	if !report.AllOK {
		t.Fatal("all should succeed")
	}
	if m1.getCallCount() != 1 || m2.getCallCount() != 1 {
		t.Fatal("each module should be called once")
	}
}

func TestReloadAll_Empty(t *testing.T) {
	gr := NewGlobalReloader("")

	report, err := gr.ReloadAll()
	if err != nil {
		t.Fatalf("ReloadAll error: %v", err)
	}
	if !report.AllOK {
		t.Fatal("empty reload should succeed")
	}
	if len(report.Results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(report.Results))
	}
}

func TestReloadAll_UsesRegistrationOrder(t *testing.T) {
	gr := NewGlobalReloader("")
	var (
		mu    sync.Mutex
		order []string
	)
	register := func(name string) {
		gr.Register(name, func(interface{}) error {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			return nil
		})
	}

	register("router")
	register("security-runtime")
	register("listener")
	// Re-registering updates the callback but must not make reload ordering
	// depend on when a module is refreshed.
	register("router")

	report, err := gr.ReloadAll()
	if err != nil || !report.AllOK {
		t.Fatalf("ReloadAll failed: report=%+v err=%v", report, err)
	}
	if got, want := fmt.Sprint(order), "[router security-runtime listener]"; got != want {
		t.Fatalf("reload order = %s, want %s", got, want)
	}
}

func TestReloadAll_RecoversPanicAndContinues(t *testing.T) {
	gr := NewGlobalReloader("")
	gr.Register("panic", func(interface{}) error { panic("bad reload") })
	called := atomic.Bool{}
	gr.Register("healthy", func(interface{}) error {
		called.Store(true)
		return nil
	})

	report, err := gr.ReloadAll()
	if err != nil {
		t.Fatalf("ReloadAll returned unexpected error: %v", err)
	}
	if report.AllOK || report.Results[0].Success || report.Results[0].Error == "" {
		t.Fatalf("panic result not reported correctly: %+v", report.Results[0])
	}
	if !called.Load() || !report.Results[1].Success {
		t.Fatalf("reload did not continue after panic: %+v", report.Results)
	}
}

func TestSlowReloadDoesNotBlockRegister(t *testing.T) {
	gr := NewGlobalReloader("")
	started := make(chan struct{})
	release := make(chan struct{})
	gr.Register("slow", func(interface{}) error {
		close(started)
		<-release
		return nil
	})

	doneReload := make(chan struct{})
	go func() {
		defer close(doneReload)
		_, _ = gr.ReloadAll()
	}()
	<-started

	doneRegister := make(chan struct{})
	go func() {
		gr.Register("added-during-reload", func(interface{}) error { return nil })
		close(doneRegister)
	}()

	select {
	case <-doneRegister:
		// The registry lock is not held while the slow callback runs.
	case <-time.After(time.Second):
		t.Fatal("Register was blocked by a slow reload callback")
	}
	close(release)
	<-doneReload

	// The in-flight ReloadAll uses its initial snapshot; the new module is
	// available to the next transaction.
	report, err := gr.ReloadAll()
	if err != nil || len(report.Results) != 2 {
		t.Fatalf("newly registered module missing from next reload: report=%+v err=%v", report, err)
	}
}

// ============================================================
// 并发安全测试
// ============================================================

func TestConcurrentReload(t *testing.T) {
	gr := NewGlobalReloader("")
	m := newMockModule("mod1", false)
	gr.Register("mod1", m.reload)

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			gr.ReloadModules([]ModuleConfig{
				{Name: "mod1", Cfg: v},
			})
		}(i)
	}
	wg.Wait()

	// 所有调用都应该成功
	if gr.Version() != 100 {
		t.Fatalf("version should be 100, got %d", gr.Version())
	}
}

func TestConcurrentRegisterAndReload(t *testing.T) {
	gr := NewGlobalReloader("")

	var wg sync.WaitGroup
	// 并发注册
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			name := fmt.Sprintf("mod-%d", v)
			m := newMockModule(name, false)
			gr.Register(name, m.reload)
		}(i)
	}
	wg.Wait()

	// 并发重载
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			name := fmt.Sprintf("mod-%d", v)
			gr.ReloadModules([]ModuleConfig{
				{Name: name, Cfg: v},
			})
		}(i)
	}
	wg.Wait()
}

// ============================================================
// 时间戳测试
// ============================================================

func TestLastReload(t *testing.T) {
	gr := NewGlobalReloader("")
	m := newMockModule("mod1", false)
	gr.Register("mod1", m.reload)

	if gr.LastReload() != 0 {
		t.Fatal("initial LastReload should be 0")
	}

	before := time.Now().UnixMilli()
	gr.ReloadModules([]ModuleConfig{{Name: "mod1"}})
	after := time.Now().UnixMilli()

	lastReload := gr.LastReload()
	if lastReload < before || lastReload > after {
		t.Fatalf("LastReload %d not in range [%d, %d]", lastReload, before, after)
	}
}

func TestLastReloadConcurrentWithReload(t *testing.T) {
	gr := NewGlobalReloader("")
	gr.Register("mod1", func(interface{}) error { return nil })

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = gr.LastReload()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gr.ReloadModules([]ModuleConfig{{Name: "mod1"}})
		}()
	}
	wg.Wait()
	if gr.LastReload() == 0 {
		t.Fatal("LastReload was not published")
	}
}

// ============================================================
// ReloadReport 格式测试
// ============================================================

func TestReloadReport_Fields(t *testing.T) {
	gr := NewGlobalReloader("")
	m1 := newMockModule("ok", false)
	m2 := newMockModule("fail", true)

	gr.Register("ok", m1.reload)
	gr.Register("fail", m2.reload)

	report := gr.ReloadModules([]ModuleConfig{
		{Name: "ok", Cfg: nil},
		{Name: "fail", Cfg: nil},
	})

	if report.Version != 1 {
		t.Fatalf("version: %d", report.Version)
	}
	if report.AllOK {
		t.Fatal("should not be all OK")
	}
	if report.Took == "" {
		t.Fatal("took should not be empty")
	}
	if len(report.Results) != 2 {
		t.Fatalf("results: %d", len(report.Results))
	}

	// 检查成功结果
	for _, r := range report.Results {
		if r.Module == "ok" {
			if !r.Success {
				t.Fatal("ok module should succeed")
			}
			if r.Error != "" {
				t.Fatal("ok module should have no error")
			}
		}
		if r.Module == "fail" {
			if r.Success {
				t.Fatal("fail module should fail")
			}
			if r.Error == "" {
				t.Fatal("fail module should have error")
			}
		}
	}
}

// ============================================================
// Mock 模块配置透传测试
// ============================================================

func TestConfigPassthrough(t *testing.T) {
	gr := NewGlobalReloader("")
	m := newMockModule("mod1", false)
	gr.Register("mod1", m.reload)

	cfg := map[string]string{"key": "value"}
	gr.ReloadModules([]ModuleConfig{
		{Name: "mod1", Cfg: cfg},
	})

	received := m.getLastCfg()
	receivedMap, ok := received.(map[string]string)
	if !ok {
		t.Fatalf("config not passed through: %T", received)
	}
	if receivedMap["key"] != "value" {
		t.Fatalf("config value mismatch: %v", receivedMap)
	}
}
