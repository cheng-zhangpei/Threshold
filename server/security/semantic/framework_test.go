package semantic

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

type frameworkTestFilter func(context.Context, OperationView) CheckResult

func (f frameworkTestFilter) Check(ctx context.Context, v OperationView) CheckResult {
	return f(ctx, v)
}

func frameworkEvents() []Event {
	return []Event{{ParserKind: UserAgentJSON, Content: "hello", Claims: Claims{Role: "user", AgentID: "peer"}, Identity: &VerifiedIdentity{SubjectID: "caller", PeerID: "peer"}}}
}
func frameworkConfig() Config {
	c := identityConfig(UserAgentJSON)
	c.Parsers[0].Profile = "custom"
	c.Profiles = []Profile{{Name: "custom", Filters: []FilterSpec{{Name: "custom"}}}}
	return c
}
func frameworkManager(t *testing.T, f frameworkTestFilter) *Manager {
	t.Helper()
	r := DefaultRegistry()
	if err := r.Register("custom", func(json.RawMessage) (Filter, error) { return f, nil }); err != nil {
		t.Fatal(err)
	}
	m, err := NewManagerWithRegistry(frameworkConfig(), []string{"app"}, r)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// 身份模式自动启用基础策略；仅解析旧配置不被偷偷升级。
func TestFrameworkDefaultAndCompatibility(t *testing.T) {
	for _, kind := range []string{UserAgentJSON, AgentAgentJSON} {
		m, err := NewManager(identityConfig(kind), []string{"app"})
		if err != nil {
			t.Fatal(err)
		}
		events := frameworkEvents()
		events[0].ParserKind = kind
		events[0].Claims.Kind = "message"
		for _, n := range []int{16384, 16385} {
			events[0].Content = strings.Repeat("x", n)
			err = m.Check(context.Background(), testInput(""), events)
			if (err != nil) != (n > 16384) {
				t.Fatalf("kind=%s bytes=%d err=%v", kind, n, err)
			}
		}
		events[0].Content = "ok"
		if kind == AgentAgentJSON {
			for _, k := range []string{"message", "reply", "delegate", ""} {
				events[0].Claims.Kind = k
				err = m.Check(context.Background(), testInput(""), events)
				if (err != nil) != (k != "message" && k != "reply") {
					t.Fatalf("kind=%s err=%v", k, err)
				}
			}
		}
	}
	c := identityConfig(UserAgentJSON)
	c.Identity = nil
	m, err := NewManager(c, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Check(context.Background(), testInput(""), nil); err != nil {
		t.Fatal(err)
	}
}

func TestFrameworkConfigurationRejected(t *testing.T) {
	cases := map[string]func(*Config){
		"identity missing":       func(c *Config) { c.Identity = nil },
		"identity disabled":      func(c *Config) { c.Identity.Enabled = false },
		"unknown profile":        func(c *Config) { c.Parsers[0].Profile = "missing" },
		"reserved":               func(c *Config) { c.Profiles[0].Name = "default" },
		"empty":                  func(c *Config) { c.Profiles[0].Filters = nil },
		"duplicate filter":       func(c *Config) { c.Profiles[0].Filters = append(c.Profiles[0].Filters, c.Profiles[0].Filters[0]) },
		"unknown filter":         func(c *Config) { c.Profiles[0].Filters[0].Name = "missing" },
		"unknown args":           func(c *Config) { c.Profiles[0].Filters[0].Args = map[string]any{"typo": true} },
		"negative budget":        func(c *Config) { c.Profiles[0].TimeoutMS = -1 },
		"excess budget":          func(c *Config) { c.Profiles[0].TimeoutMS = 2001 },
		"invalid content budget": func(c *Config) { c.Profiles[0].Filters[0].Args = map[string]any{"max_content_bytes": -1} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := frameworkConfig()
			c.Profiles[0].Filters[0].Name = "message-policy"
			mutate(&c)
			if _, err := NewManager(c, []string{"app"}); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

// 失败立即终止，后续 Pass 不得覆盖拒绝；全不适用也不等于授权。
func TestFrameworkFailClosed(t *testing.T) {
	for _, status := range []Status{Deny, Failed, Status("invalid"), NotApplicable} {
		t.Run(string(status), func(t *testing.T) {
			m := frameworkManager(t, func(context.Context, OperationView) CheckResult { return CheckResult{Status: status} })
			if err := m.Check(context.Background(), testInput(""), frameworkEvents()); err == nil {
				t.Fatal("failure accepted")
			}
		})
	}
	m := frameworkManager(t, func(context.Context, OperationView) CheckResult { panic("secret payload") })
	if err := m.Check(context.Background(), testInput(""), frameworkEvents()); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("panic handling: %v", err)
	}
	called := false
	f := &Framework{filters: []configuredFilter{{filter: frameworkTestFilter(func(context.Context, OperationView) CheckResult { return CheckResult{Status: Deny} })}, {filter: frameworkTestFilter(func(context.Context, OperationView) CheckResult { called = true; return CheckResult{Status: Pass} })}}}
	if f.run(context.Background(), OperationView{}) == nil || called {
		t.Fatal("deny did not short circuit")
	}
}

func TestFrameworkIsolationAndConcurrentCalls(t *testing.T) {
	m := frameworkManager(t, func(ctx context.Context, v OperationView) CheckResult {
		first := v.Events()
		first[0].Content = "changed"
		first[0].Identity.SubjectID = "changed"
		if v.Context().Body != nil || v.Events()[0].Content != "hello" || v.Events()[0].Identity.SubjectID != "caller" {
			return CheckResult{Status: Deny}
		}
		return CheckResult{Status: Pass}
	})
	events := frameworkEvents()
	in := testInput("sensitive")
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.Check(context.Background(), in, events); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if events[0].Content != "hello" || events[0].Identity.SubjectID != "caller" {
		t.Fatal("caller events mutated")
	}
}

func TestFrameworkCancellationAndCooperativeDeadline(t *testing.T) {
	called := false
	m := frameworkManager(t, func(context.Context, OperationView) CheckResult { called = true; return CheckResult{Status: Pass} })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if m.Check(ctx, testInput(""), frameworkEvents()) == nil || called {
		t.Fatal("cancelled context reached plugin")
	}
	m = frameworkManager(t, func(ctx context.Context, _ OperationView) CheckResult { <-ctx.Done(); return CheckResult{Status: Pass} })
	m.frameworks["custom"].timeout = time.Millisecond
	if m.Check(context.Background(), testInput(""), frameworkEvents()) == nil {
		t.Fatal("late Pass accepted")
	}
}

func TestFrameworkRegistryAndFactoryPanic(t *testing.T) {
	r := DefaultRegistry()
	factory := func(json.RawMessage) (Filter, error) { panic("secret") }
	if err := r.Register("custom", factory); err != nil {
		t.Fatal(err)
	}
	if err := r.Register("custom", factory); err == nil {
		t.Fatal("duplicate registration accepted")
	}
	if _, err := NewManagerWithRegistry(frameworkConfig(), []string{"app"}, r); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("factory panic: %v", err)
	}
	snap := r.snapshot()
	if err := r.Register("later", factory); err != nil {
		t.Fatal(err)
	}
	if _, ok := snap["later"]; ok {
		t.Fatal("registry snapshot mutated")
	}
	// 同名第三方实现不能替换不可关闭的默认预算。
	r = NewRegistry()
	_ = r.Register("message-policy", func(json.RawMessage) (Filter, error) {
		return frameworkTestFilter(func(context.Context, OperationView) CheckResult { return CheckResult{Status: Pass} }), nil
	})
	c := frameworkConfig()
	c.Profiles[0].Filters[0].Name = "message-policy"
	m, err := NewManagerWithRegistry(c, []string{"app"}, r)
	if err != nil {
		t.Fatal(err)
	}
	events := frameworkEvents()
	events[0].Content = strings.Repeat("x", 16385)
	if m.Check(context.Background(), testInput(""), events) == nil {
		t.Fatal("custom registration bypassed default")
	}
}

func TestFrameworkRequiredClaims(t *testing.T) {
	c := frameworkConfig()
	c.Profiles[0].Filters = []FilterSpec{{Name: "required-claims", Args: map[string]any{"fields": []string{"task_id", "message_id", "agent_id"}}}}
	m, err := NewManager(c, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	events := frameworkEvents()
	if m.Check(context.Background(), testInput(""), events) == nil {
		t.Fatal("missing claims accepted")
	}
	events[0].Claims.TaskID = "task"
	events[0].Claims.MessageID = "message"
	if err := m.Check(context.Background(), testInput(""), events); err != nil {
		t.Fatal(err)
	}
	events[0].Claims.TaskID = " \t"
	if m.Check(context.Background(), testInput(""), events) == nil {
		t.Fatal("blank claim accepted")
	}
	for _, fields := range [][]string{nil, {"unknown"}, {"agent_id", "agent_id"}} {
		c.Profiles[0].Filters[0].Args["fields"] = fields
		if _, err := NewManager(c, []string{"app"}); err == nil {
			t.Fatalf("invalid fields accepted: %v", fields)
		}
	}
}

// 不依赖耗时阈值比较：直接检查串行插件拿到的截止时间完全一致。
func TestFrameworkSharesDeadlineAcrossFilters(t *testing.T) {
	r := DefaultRegistry()
	var first time.Time
	_ = r.Register("first", func(json.RawMessage) (Filter, error) {
		return frameworkTestFilter(func(ctx context.Context, _ OperationView) CheckResult {
			var ok bool
			first, ok = ctx.Deadline()
			if !ok {
				return CheckResult{Status: Deny}
			}
			return CheckResult{Status: Pass}
		}), nil
	})
	_ = r.Register("second", func(json.RawMessage) (Filter, error) {
		return frameworkTestFilter(func(ctx context.Context, _ OperationView) CheckResult {
			deadline, ok := ctx.Deadline()
			if !ok || !deadline.Equal(first) {
				return CheckResult{Status: Deny}
			}
			return CheckResult{Status: Pass}
		}), nil
	})
	c := frameworkConfig()
	c.Profiles[0].Filters = []FilterSpec{{Name: "first"}, {Name: "second"}}
	m, err := NewManagerWithRegistry(c, []string{"app"}, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Check(context.Background(), testInput(""), frameworkEvents()); err != nil {
		t.Fatal(err)
	}
}

// Runtime 保存的配置也是快照。特别是算法参数可能含大整数，克隆不能用 float64
// 往返造成精度损失，也不能与调用方共享嵌套参数切片。
func TestFrameworkConfigClonePreservesParameters(t *testing.T) {
	cfg := Config{Profiles: []Profile{{Name: "example", Filters: []FilterSpec{{Name: "custom", Args: map[string]any{
		"counter": int64(9007199254740993), "fields": []any{"task_id"},
	}}}}}}
	cloned := CloneConfig(cfg)
	raw, err := json.Marshal(cloned.Profiles[0].Filters[0].Args)
	if err != nil || !strings.Contains(string(raw), "9007199254740993") {
		t.Fatalf("integer changed: %s %v", raw, err)
	}
	cloned.Profiles[0].Filters[0].Args["fields"].([]any)[0] = "message_id"
	if cfg.Profiles[0].Filters[0].Args["fields"].([]any)[0] != "task_id" {
		t.Fatal("parameter slice aliases original config")
	}
}
