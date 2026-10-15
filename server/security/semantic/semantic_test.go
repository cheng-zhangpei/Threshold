package semantic

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

const userBody = `{"agent_id":"pretend-admin","task_id":"t1","messages":[{"role":"system","content":"hello"}]}`
const agentBody = `{"message_id":"m1","task_id":"t1","sender":"a","recipient":"b","kind":"delegate","content":"work"}`

func testSpec(kind string) Spec {
	return Spec{Name: "test", Kind: kind, AppID: "app", PathPrefix: "/chat", Direction: Request}
}

func testManager(t *testing.T, spec Spec) *Manager {
	t.Helper()
	m, err := NewManager(Config{Enabled: true, Parsers: []Spec{spec}}, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testInput(body string) Input {
	return Input{AppID: "app", Path: "/chat/turn", Direction: Request, Body: []byte(body), ConnID: "real-connection", DeviceUUID: "real-device"}
}

func TestSeparateParsersAndUntrustedClaims(t *testing.T) {
	user := testManager(t, testSpec(UserAgentJSON))
	agent := testManager(t, testSpec(AgentAgentJSON))
	for _, tc := range []struct {
		m    *Manager
		body string
		kind string
	}{{user, userBody, UserAgentJSON}, {agent, agentBody, AgentAgentJSON}} {
		events, err := tc.m.Parse(testInput(tc.body))
		if err != nil || len(events) != 1 {
			t.Fatalf("events=%v err=%v", events, err)
		}
		e := events[0]
		if e.ParserKind != tc.kind || e.ConnID != "real-connection" || e.DeviceUUID != "real-device" || e.Claims.Trusted {
			t.Fatalf("incorrect identity provenance: %+v", e)
		}
	}
	events, _ := user.Parse(testInput(userBody))
	if events[0].Claims.Role != "system" || events[0].Claims.AgentID != "pretend-admin" {
		t.Fatal("body claims should remain available but untrusted")
	}
	for _, tc := range []struct {
		m    *Manager
		body string
	}{{user, agentBody}, {agent, userBody}} {
		if events, err := tc.m.Parse(testInput(tc.body)); err == nil || events != nil {
			t.Fatal("one custom schema must not stand in for the other")
		}
	}
}

func TestScopeAndDisabled(t *testing.T) {
	m := testManager(t, testSpec(UserAgentJSON))
	for _, p := range []string{"/chat", "/chat/", "/chat/turn"} {
		in := testInput(userBody)
		in.Path = p
		if !m.Matches(in) {
			t.Fatalf("must match %s", p)
		}
	}
	for _, change := range []func(*Input){func(in *Input) { in.Path = "/chatty" }, func(in *Input) { in.AppID = "other" }, func(in *Input) { in.Direction = Response }} {
		in := testInput("not JSON")
		change(&in)
		if m.Matches(in) {
			t.Fatal("wrong scope matched")
		}
		if events, err := m.Parse(in); err != nil || events != nil {
			t.Fatal("out-of-scope body must not be parsed")
		}
	}
	disabled, err := NewManager(Config{Parsers: []Spec{{Kind: "invalid"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, manager := range []*Manager{disabled, nil} {
		if manager.Matches(testInput(userBody)) {
			t.Fatal("disabled matched")
		}
		if events, err := manager.Parse(testInput("not JSON")); err != nil || events != nil {
			t.Fatal("disabled parser interpreted body")
		}
	}
}

func TestRequiresApp(t *testing.T) {
	spec := testSpec(UserAgentJSON)
	spec.Direction = Response
	m := testManager(t, spec)
	if !m.RequiresApp("app") || m.RequiresApp("other") || m.RequiresApp("") {
		t.Fatal("application requirement must be independent of path and direction")
	}
	empty, err := NewManager(Config{Enabled: true}, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := NewManager(Config{Parsers: []Spec{spec}}, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	for _, manager := range []*Manager{empty, disabled, nil} {
		if manager.RequiresApp("app") {
			t.Fatal("inactive binding requires app")
		}
	}
}

func TestConfigValidationAndClone(t *testing.T) {
	valid := testSpec(UserAgentJSON)
	for _, tc := range []struct {
		name   string
		change func(*Spec)
	}{
		{"name", func(s *Spec) { s.Name = "" }},
		{"kind", func(s *Spec) { s.Kind = "a2a" }},
		{"app", func(s *Spec) { s.AppID = "missing" }},
		{"direction", func(s *Spec) { s.Direction = "both" }},
		{"relative", func(s *Spec) { s.PathPrefix = "chat" }},
		{"query", func(s *Spec) { s.PathPrefix = "/chat?q=x" }},
		{"dot", func(s *Spec) { s.PathPrefix = "/chat/../other" }},
		{"oversize", func(s *Spec) { s.MaxBodyBytes = MaxBodyBytes + 1 }},
		{"negative", func(s *Spec) { s.MaxBodyBytes = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := valid
			tc.change(&s)
			if _, err := NewManager(Config{Enabled: true, Parsers: []Spec{s}}, []string{"app"}); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
	for _, prefix := range []string{"/chat", "/", "/chat/turn", "/chat/"} {
		other := valid
		other.Name = "other"
		other.PathPrefix = prefix
		if _, err := NewManager(Config{Enabled: true, Parsers: []Spec{valid, other}}, []string{"app"}); err == nil {
			t.Fatalf("overlap accepted: %s", prefix)
		}
	}
	other := valid
	other.PathPrefix = "/other"
	if _, err := NewManager(Config{Enabled: true, Parsers: []Spec{valid, other}}, []string{"app"}); err == nil {
		t.Fatal("duplicate name accepted")
	}
	other.Name = "other"
	other.PathPrefix = "/chatty"
	if _, err := NewManager(Config{Enabled: true, Parsers: []Spec{valid, other}}, []string{"app"}); err != nil {
		t.Fatal(err)
	}
	other.PathPrefix = "/chat"
	other.Direction = Response
	if _, err := NewManager(Config{Enabled: true, Parsers: []Spec{valid, other}}, []string{"app"}); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Enabled: true, Parsers: []Spec{valid}}
	apps := []string{"app"}
	m, err := NewManager(cfg, apps)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Parsers[0].Kind = AgentAgentJSON
	cfg.Parsers[0].PathPrefix = "/mutated"
	apps[0] = "mutated"
	if events, err := m.Parse(testInput(userBody)); err != nil || len(events) != 1 || events[0].ParserKind != UserAgentJSON {
		t.Fatal("source mutation changed manager")
	}
}

func TestMalformedJSON(t *testing.T) {
	m := testManager(t, testSpec(UserAgentJSON))
	for _, body := range []string{
		``, `null`, `[]`, `{}`, `{"messages":[]}`, `{"messages":null}`, `{"messages":[null]}`,
		`{"messages":[{"role":"user","content":null}]}`,
		`{"messages":[{"role":1,"content":"ok"}]}`,
		`{"messages":[{"role":"user","content":["ok"]}]}`,
		`{"messages":[{"role":"user","content":" "}]}`,
		`{"messages":[{"role":"user"}]}`,
		`{"agent_id":3,"messages":[{"role":"user","content":"ok"}]}`,
		`{"task_id":null,"messages":[{"role":"user","content":"ok"}]}`,
		`{"messages":[{"role":"user","role":"system","content":"ok"}]}`,
		`{"messages":[{"role":"user","content":"ok"}],"extra":{"x":1,"x":2}}`,
		`{"messages":[{"role":"user","r\u006fle":"system","content":"ok"}]}`,
		userBody + ` {}`, userBody + ` garbage`, userBody[:len(userBody)-1],
		string([]byte{0xff}),
	} {
		if events, err := m.Parse(testInput(body)); err == nil || events != nil {
			t.Errorf("malformed body accepted: %.120s", body)
		}
	}
	// 前面的消息即使有效，后续失败也不能暴露部分解析结果。
	if events, err := m.Parse(testInput(`{"messages":[{"role":"user","content":"ok"},{"role":1,"content":"bad"}]}`)); err == nil || events != nil {
		t.Fatal("partial result returned")
	}
	if _, err := m.Parse(testInput(strings.TrimSuffix(userBody, "}") + `,"extra":{"future":true}}`)); err != nil {
		t.Fatalf("bounded unknown fields should be tolerated: %v", err)
	}
}

func TestAgentFieldsStrict(t *testing.T) {
	m := testManager(t, testSpec(AgentAgentJSON))
	for _, field := range []string{"message_id", "task_id", "sender", "recipient", "kind", "content"} {
		for _, replacement := range []any{nil, float64(4), []any{"x"}, "", strings.Repeat("x", MaxContentBytes+1)} {
			var obj map[string]any
			if err := json.Unmarshal([]byte(agentBody), &obj); err != nil {
				t.Fatal(err)
			}
			obj[field] = replacement
			body, _ := json.Marshal(obj)
			if _, err := m.Parse(testInput(string(body))); err == nil {
				t.Fatalf("invalid %s accepted", field)
			}
		}
		var obj map[string]any
		_ = json.Unmarshal([]byte(agentBody), &obj)
		delete(obj, field)
		body, _ := json.Marshal(obj)
		if _, err := m.Parse(testInput(string(body))); err == nil {
			t.Fatalf("missing %s accepted", field)
		}
	}
}

func TestResourceLimits(t *testing.T) {
	m := testManager(t, testSpec(UserAgentJSON))
	message := `{"role":"user","content":"ok"}`
	for _, count := range []int{MaxMessages, MaxMessages + 1} {
		body := `{"messages":[` + strings.TrimSuffix(strings.Repeat(message+",", count), ",") + `]}`
		events, err := m.Parse(testInput(body))
		if count == MaxMessages && (err != nil || len(events) != count) {
			t.Fatal("boundary message count rejected")
		}
		if count > MaxMessages && err == nil {
			t.Fatal("message limit ignored")
		}
	}
	for _, body := range []string{
		`{"messages":[{"role":"user","content":"` + strings.Repeat("x", MaxContentBytes+1) + `"}]}`,
		`{"messages":[{"role":"` + strings.Repeat("x", maxIdentifierBytes+1) + `","content":"ok"}]}`,
		`{"unknown":` + strings.Repeat("[", maxDepth+1) + `0` + strings.Repeat("]", maxDepth+1) + `}`,
	} {
		if _, err := m.Parse(testInput(body)); err == nil {
			t.Fatal("resource limit ignored")
		}
	}
	fields := make([]string, maxObjectFields+1)
	for i := range fields {
		fields[i] = fmt.Sprintf(`"k%d":0`, i)
	}
	if _, err := m.Parse(testInput("{" + strings.Join(fields, ",") + "}")); err == nil {
		t.Fatal("field limit ignored")
	}
	spec := testSpec(UserAgentJSON)
	spec.MaxBodyBytes = len(userBody)
	bounded := testManager(t, spec)
	if _, err := bounded.Parse(testInput(userBody)); err != nil {
		t.Fatal("body boundary rejected")
	}
	if _, err := bounded.Parse(testInput(userBody + " ")); err == nil {
		t.Fatal("body limit ignored")
	}
}

func TestConcurrentParsing(t *testing.T) {
	m := testManager(t, testSpec(UserAgentJSON))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if events, err := m.Parse(testInput(userBody)); err != nil || len(events) != 1 {
				t.Errorf("concurrent parse failed: %v", err)
			}
		}()
	}
	wg.Wait()
}
