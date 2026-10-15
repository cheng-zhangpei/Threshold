package portrait

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"Threshold/pkg/storage"
	"Threshold/pkg/types"
)

func agentSnapshot(tenant, agent string) *AgentProfile {
	return &AgentProfile{TenantID: tenant, AgentID: agent, Conversations: 2, Messages: 10, ToolCalls: 3, Alerts: 1,
		FirstSeenAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), LastSeenAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}
}

func TestAgentProfileNamespaceAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portrait.db")
	db, err := storage.NewBoltStore(path)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(db)
	// 分隔符、中文和看似路径的身份只是普通身份字符串，不得改变键结构。
	identities := [][2]string{{"tenant-a", "agent"}, {"tenant-b", "agent"}, {"tenant-a", "other"}, {"租户/a|b", "../agent|/x"}, {"a/b", "c"}, {"a", "b/c"}}
	for i, ids := range identities {
		p := agentSnapshot(ids[0], ids[1])
		p.Messages = uint64(i + 1)
		if err := s.PutAgentProfile(ids[0], ids[1], p); err != nil {
			t.Fatal(err)
		}
		// 相同快照重放不应累加画像。
		if err := s.PutAgentProfile(ids[0], ids[1], p); err != nil {
			t.Fatal(err)
		}
		key, _ := agentProfileKey(ids[0], ids[1])
		if !isAgentProfileKey(key) || strings.Contains(string(key), "|") {
			t.Fatalf("unsafe key: %q", key)
		}
	}
	p := agentSnapshot("tenant-a", "agent")
	p.Messages = 42
	if err := s.PutAgentProfile("tenant-a", "agent", p); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.NewBoltStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s = NewStore(db)
	for i, ids := range identities {
		got, err := s.GetAgentProfile(ids[0], ids[1])
		if err != nil {
			t.Fatal(err)
		}
		want := agentSnapshot(ids[0], ids[1])
		want.Messages = uint64(i + 1)
		if i == 0 {
			want.Messages = 42
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("identity %v got=%+v want=%+v", ids, got, want)
		}
	}
	if got, err := s.GetAgentProfile("absent", "absent"); err != nil || got != nil {
		t.Fatalf("missing=%+v err=%v", got, err)
	}
}

func TestAgentProfileCoexistsWithLegacyEvidence(t *testing.T) {
	s := newPortraitTestStore(t)
	p := agentSnapshot("tenant", "agent")
	if err := s.PutAgentProfile("tenant", "agent", p); err != nil {
		t.Fatal(err)
	}
	// 即使历史 userID 与新命名空间长得一样，其后仍有 |，不能被误识别为 Agent key。
	key, _ := agentProfileKey("tenant", "agent")
	userID := string(key)
	start := time.Now().UTC()
	for i := 0; i < MaxHistoryPerUser+3; i++ {
		summary := &types.ConnectionSummary{ConnectionID: "connection", UserID: userID, ConnectedAt: start.Add(time.Duration(i) * time.Second), EndedAt: start.Add(time.Duration(i+1) * time.Second)}
		if err := s.AppendSummary(userID, summary); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.RecoverSummaries()
	if err != nil || len(all) != MaxHistoryPerUser {
		t.Fatalf("legacy recovery count=%d err=%v", len(all), err)
	}
	history, err := s.GetHistoryChecked(userID, 100)
	if err != nil || len(history) != MaxHistoryPerUser {
		t.Fatalf("legacy history count=%d err=%v", len(history), err)
	}
	if got, err := s.GetAgentProfile("tenant", "agent"); err != nil || !reflect.DeepEqual(got, p) {
		t.Fatalf("trim corrupted Agent snapshot: %+v %v", got, err)
	}
	// 新画像损坏单独报错，不阻断连接层恢复；旧连接证据损坏仍必须阻断恢复。
	if err := s.store.Update(func(tx storage.Tx) error { return tx.Put(storage.BucketPortraits, key, []byte("bad json")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAgentProfile("tenant", "agent"); err == nil {
		t.Fatal("corrupt Agent JSON accepted")
	}
	if _, err := s.RecoverSummaries(); err != nil {
		t.Fatalf("Agent record misread as connection: %v", err)
	}
	badLegacyKey := summaryKey(userID, start, "broken")
	if isAgentProfileKey(badLegacyKey) {
		t.Fatal("legacy key mistaken for Agent key")
	}
	if err := s.store.Update(func(tx storage.Tx) error { return tx.Put(storage.BucketPortraits, badLegacyKey, []byte("bad json")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecoverSummaries(); err == nil {
		t.Fatal("corrupt legacy evidence was ignored")
	}
}

func TestAgentProfileValidation(t *testing.T) {
	s := newPortraitTestStore(t)
	for _, id := range []string{"", " a", "a\n", strings.Repeat("x", maxAgentIdentityBytes+1), string([]byte{0xff})} {
		if _, err := s.GetAgentProfile(id, "agent"); err == nil {
			t.Errorf("invalid tenant accepted: %q", id)
		}
		if err := s.PutAgentProfile("tenant", id, agentSnapshot("tenant", id)); err == nil {
			t.Errorf("invalid Agent accepted: %q", id)
		}
	}
	cases := map[string]func(*AgentProfile){
		"identity":     func(p *AgentProfile) { p.AgentID = "forged" },
		"counter":      func(p *AgentProfile) { p.Messages = maxAgentCounter + 1 },
		"zero_time":    func(p *AgentProfile) { p.FirstSeenAt = time.Time{} },
		"reverse_time": func(p *AgentProfile) { p.LastSeenAt = p.FirstSeenAt.Add(-time.Second) },
		"old_time":     func(p *AgentProfile) { p.FirstSeenAt = time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p := agentSnapshot("tenant", "agent")
			change(p)
			if err := s.PutAgentProfile("tenant", "agent", p); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
	if err := s.PutAgentProfile("tenant", "agent", nil); err == nil {
		t.Fatal("nil accepted")
	}
	key, _ := agentProfileKey("tenant", "agent")
	for _, data := range []string{"", "null", "{}", "{", `{"tenant_id":"tenant","agent_id":"agent","unknown":1}`, strings.Repeat("x", maxAgentProfileBytes+1)} {
		if err := s.store.Update(func(tx storage.Tx) error { return tx.Put(storage.BucketPortraits, key, []byte(data)) }); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetAgentProfile("tenant", "agent"); err == nil {
			t.Errorf("bad data accepted: %.80q", data)
		}
	}
	for _, key := range []string{agentProfilePrefix, agentProfilePrefix + "a/b/c", agentProfilePrefix + "dGVuYW50=/YWdlbnQ", agentProfilePrefix + "dGVuYW50/YWdlbnQ|legacy", agentProfilePrefix + "/"} {
		if isAgentProfileKey([]byte(key)) {
			t.Errorf("invalid namespace key accepted: %q", key)
		}
	}
}
