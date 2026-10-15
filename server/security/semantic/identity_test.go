package semantic

import (
	"sync"
	"testing"
)

func identityConfig(kind string) Config {
	request := testSpec(kind)
	response := request
	response.Name, response.Direction = "response", Response
	subjectKind := "user"
	if kind == AgentAgentJSON {
		subjectKind = "agent"
	}
	return Config{Enabled: true, Parsers: []Spec{request, response}, Identity: &IdentityPolicy{Enabled: true, Bindings: []IdentityBinding{{DeviceUUID: "real-device", AppID: "app", TenantID: "tenant", SubjectID: "caller", SubjectKind: subjectKind, AllowedPeers: []string{"peer", "other"}}}}}
}

func TestIdentityAuthorizationBranches(t *testing.T) {
	for _, kind := range []string{UserAgentJSON, AgentAgentJSON} {
		t.Run(kind, func(t *testing.T) {
			m, err := NewManager(identityConfig(kind), []string{"app"})
			if err != nil {
				t.Fatal(err)
			}
			base := Event{ParserKind: kind, Claims: Claims{AgentID: "peer", Sender: "caller", Recipient: "peer", Role: "user"}}
			for _, tc := range []struct {
				name             string
				direction        Direction
				device, expected string
				mutate           func(*Event)
				deny             bool
			}{
				{"request", Request, "real-device", "", nil, false},
				{"unbound", Request, "unknown", "", nil, true},
				{"forbidden peer", Request, "real-device", "", func(e *Event) { e.Claims.AgentID = "forbidden"; e.Claims.Recipient = "forbidden" }, true},
				{"response", Response, "real-device", "peer", nil, false},
				{"response without anchor", Response, "real-device", "", nil, true},
				{"response different allowed peer", Response, "real-device", "other", nil, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					e := base
					if tc.direction == Response {
						e.Claims.Role = "assistant"
						e.Claims.Sender = "peer"
						e.Claims.Recipient = "caller"
					}
					if tc.mutate != nil {
						tc.mutate(&e)
					}
					in := testInput("")
					in.Direction = tc.direction
					in.DeviceUUID = tc.device
					got, err := m.Authorize(in, []Event{e}, tc.expected)
					if (err != nil) != tc.deny {
						t.Fatalf("deny=%v err=%v", tc.deny, err)
					}
					if !tc.deny && (got[0].Identity == nil || got[0].Identity.SubjectID != "caller" || got[0].Identity.TenantID != "tenant" || got[0].Identity.PeerID != "peer" || got[0].Claims.Trusted || e.Identity != nil) {
						t.Fatalf("invalid provenance: %+v", got)
					}
				})
			}
			if _, err := m.Authorize(testInput(""), nil, ""); err == nil {
				t.Fatal("empty operation accepted")
			}
			bad := base
			if kind == AgentAgentJSON {
				bad.Claims.Sender = "spoof"
			} else {
				bad.Claims.Role = "system"
			}
			if _, err := m.Authorize(testInput(""), []Event{bad}, ""); err == nil {
				t.Fatal("spoofed privilege accepted")
			}
			cfg := identityConfig(kind)
			cfg.Identity.Bindings[0].SubjectKind = "agent"
			if kind == AgentAgentJSON {
				cfg.Identity.Bindings[0].SubjectKind = "user"
			}
			wrong, _ := NewManager(cfg, []string{"app"})
			if _, err := wrong.Authorize(testInput(""), []Event{base}, ""); err == nil {
				t.Fatal("wrong subject kind accepted")
			}
		})
	}
}

func TestIdentityConfigurationAndSnapshots(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Identity.Bindings = append(c.Identity.Bindings, c.Identity.Bindings[0]) },
		func(c *Config) { c.Identity.Bindings[0].AllowedPeers = nil },
		func(c *Config) { c.Identity.Bindings[0].AllowedPeers = []string{"peer", "peer"} },
		func(c *Config) { c.Identity.Bindings[0].TenantID = "bad\nidentity" },
		func(c *Config) { c.Identity.Bindings[0].AppID = "unknown" },
		func(c *Config) { c.Parsers = c.Parsers[1:] },
		func(c *Config) { c.Parsers[1].PathPrefix = "/different" },
		func(c *Config) { c.Parsers[1].Kind = AgentAgentJSON },
	} {
		cfg := identityConfig(UserAgentJSON)
		mutate(&cfg)
		if _, err := NewManager(cfg, []string{"app"}); err == nil {
			t.Fatal("invalid identity configuration accepted")
		}
	}
	cfg := identityConfig(UserAgentJSON)
	cloned := CloneConfig(cfg)
	m, err := NewManager(cfg, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Identity.Bindings[0].AllowedPeers[0] = "changed"
	cfg.Identity.Bindings[0].SubjectID = "changed"
	cfg.Parsers[0].PathPrefix = "/changed"
	if cloned.Identity.Bindings[0].AllowedPeers[0] != "peer" || cloned.Identity.Bindings[0].SubjectID != "caller" || cloned.Parsers[0].PathPrefix != "/chat" {
		t.Fatal("clone aliases configuration")
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := m.Authorize(testInput(""), []Event{{ParserKind: UserAgentJSON, Claims: Claims{AgentID: "peer", Role: "user"}}}, "")
			if err != nil || got[0].Identity.SubjectID != "caller" {
				t.Errorf("snapshot changed: %v", err)
			}
		}()
	}
	wg.Wait()
	cloned.Identity.Enabled = false
	disabled, err := NewManager(cloned, []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := disabled.Authorize(testInput(""), []Event{{ParserKind: UserAgentJSON}}, "")
	if err != nil || got[0].Identity != nil {
		t.Fatal("disabled policy produced identity")
	}
}

func TestIdentityAdditionalDenialsAndHistory(t *testing.T) {
	for _, tc := range []struct {
		kind      string
		direction Direction
		claims    Claims
		deny      bool
	}{
		{UserAgentJSON, Request, Claims{AgentID: "peer", Role: "assistant"}, false},
		{UserAgentJSON, Request, Claims{AgentID: "peer", Role: "tool"}, true},
		{UserAgentJSON, Request, Claims{Role: "user"}, true},
		{UserAgentJSON, Response, Claims{AgentID: "peer", Role: "user"}, true},
		{AgentAgentJSON, Response, Claims{Sender: "peer", Recipient: "spoof"}, true},
	} {
		m, err := NewManager(identityConfig(tc.kind), []string{"app"})
		if err != nil {
			t.Fatal(err)
		}
		in := testInput("")
		in.Direction = tc.direction
		_, err = m.Authorize(in, []Event{{ParserKind: tc.kind, Claims: tc.claims}}, "peer")
		if (err != nil) != tc.deny {
			t.Fatalf("case %+v: %v", tc, err)
		}
	}
}
