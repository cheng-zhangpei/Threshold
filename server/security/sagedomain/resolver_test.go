package sagedomain

import "testing"

func testConfig() *Config {
	return &Config{Enabled: true, Domains: []DomainSpec{{
		ID: "support-notify", Enabled: true, Sidecar: "sage", Manifest: "support.yaml", DomainVersion: "v1",
		Scope: ScopeSpec{AppID: "support", PathPrefix: "/v1/tickets"},
		Invocations: []InvocationSpec{{Method: "POST", Path: "/v1/tickets/{ticket_id}/notify",
			Agent: "ops", Tool: "send_slack", Params: map[string]string{
				"ticket_id": "path.ticket_id", "channel": "body.channel", "source": "literal:shared.report",
			}},
		}}}}
}

func TestResolverBindsDeclaredAction(t *testing.T) {
	resolver, err := NewResolver(testConfig(), []string{"sage"}, []string{"support"})
	if err != nil {
		t.Fatal(err)
	}
	resolver.MarkReady([]string{"support-notify"})
	match, err := resolver.Resolve(Request{AppID: "support", Method: "POST", Path: "/v1/tickets/T1/notify", Body: []byte(`{"channel":"external"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if match.Outcome != OutcomeMatched || match.DomainID != "support-notify" || match.Agent != "ops" || match.Tool != "send_slack" {
		t.Fatalf("unexpected match: %#v", match)
	}
	if match.Params["ticket_id"] != "T1" || match.Params["channel"] != "external" || match.Params["source"] != "shared.report" {
		t.Fatalf("unexpected params: %#v", match.Params)
	}
}

func TestManagedScopeRejectsUnknownOperation(t *testing.T) {
	resolver, err := NewResolver(testConfig(), []string{"sage"}, []string{"support"})
	if err != nil {
		t.Fatal(err)
	}
	resolver.MarkReady([]string{"support-notify"})
	match, err := resolver.Resolve(Request{AppID: "support", Method: "DELETE", Path: "/v1/tickets/T1/notify"})
	if err != nil {
		t.Fatal(err)
	}
	if match.Outcome != OutcomeUnmodeled {
		t.Fatalf("outcome = %s", match.Outcome)
	}
}

func TestUnmanagedRequestBypasses(t *testing.T) {
	resolver, err := NewResolver(testConfig(), []string{"sage"}, []string{"support", "billing"})
	if err != nil {
		t.Fatal(err)
	}
	match, err := resolver.Resolve(Request{AppID: "billing", Method: "POST", Path: "/v1/pay"})
	if err != nil || match.Outcome != OutcomeBypass {
		t.Fatalf("match=%#v err=%v", match, err)
	}
}

func TestConfiguredButNotActivatedDomainFailsClosed(t *testing.T) {
	resolver, err := NewResolver(testConfig(), []string{"sage"}, []string{"support"})
	if err != nil {
		t.Fatal(err)
	}
	status := resolver.Snapshot()
	if len(status) != 1 || status[0].State != StateConfigured {
		t.Fatalf("status = %#v", status)
	}
	match, err := resolver.Resolve(Request{AppID: "support", Method: "POST", Path: "/v1/tickets/T1/notify", Body: []byte(`{"channel":"external"}`)})
	if err != nil || match.Outcome != OutcomeStale {
		t.Fatalf("match=%#v err=%v", match, err)
	}
}

func TestStaleDomainFailsClosed(t *testing.T) {
	resolver, err := NewResolver(testConfig(), []string{"sage"}, []string{"support"})
	if err != nil {
		t.Fatal(err)
	}
	resolver.MarkAppsStale([]string{"support"}, "topology changed")
	match, err := resolver.Resolve(Request{AppID: "support", Method: "POST", Path: "/v1/tickets/T1/notify", Body: []byte(`{"channel":"external"}`)})
	if err != nil || match.Outcome != OutcomeStale || match.Reason != "topology changed" {
		t.Fatalf("match=%#v err=%v", match, err)
	}
}

func TestResolverRejectsOverlappingScopes(t *testing.T) {
	cfg := testConfig()
	second := cfg.Domains[0]
	second.ID = "support-admin"
	second.Scope.PathPrefix = "/v1/tickets/admin"
	second.Invocations[0].Path = "/v1/tickets/admin/reindex"
	cfg.Domains = append(cfg.Domains, second)
	if _, err := NewResolver(cfg, []string{"sage"}, []string{"support"}); err == nil {
		t.Fatal("overlapping scopes were accepted")
	}
}

func TestResolverSharesLogicalDomainAcrossIndependentAppBindings(t *testing.T) {
	cfg := testConfig()
	second := cfg.Domains[0]
	second.Scope = ScopeSpec{AppID: "incident", PathPrefix: "/v1/incidents"}
	second.Invocations = []InvocationSpec{{Method: "POST", Path: "/v1/incidents/{incident_id}/notify",
		Agent: "notifier", Tool: "send_external", Params: map[string]string{
			"incident_id": "path.incident_id", "channel": "body.channel",
		}}}
	cfg.Domains = append(cfg.Domains, second)
	resolver, err := NewResolver(cfg, []string{"sage"}, []string{"support", "incident"})
	if err != nil {
		t.Fatal(err)
	}
	resolver.MarkReady([]string{"support-notify"})
	for _, req := range []Request{
		{AppID: "support", Method: "POST", Path: "/v1/tickets/T1/notify", Body: []byte(`{"channel":"internal"}`)},
		{AppID: "incident", Method: "POST", Path: "/v1/incidents/I1/notify", Body: []byte(`{"channel":"external"}`)},
	} {
		match, resolveErr := resolver.Resolve(req)
		if resolveErr != nil || match.Outcome != OutcomeMatched || match.DomainID != "support-notify" {
			t.Fatalf("cross-binding match=%#v err=%v", match, resolveErr)
		}
	}

	resolver.MarkAppsStale([]string{"incident"}, "participant topology changed")
	match, err := resolver.Resolve(Request{AppID: "support", Method: "POST", Path: "/v1/tickets/T1/notify", Body: []byte(`{"channel":"internal"}`)})
	if err != nil || match.Outcome != OutcomeStale {
		t.Fatalf("other binding must become stale with shared logical domain: match=%#v err=%v", match, err)
	}
}

func TestResolverRejectsInconsistentLogicalDomainBindings(t *testing.T) {
	cfg := testConfig()
	second := cfg.Domains[0]
	second.Scope = ScopeSpec{AppID: "billing", PathPrefix: "/v1/billing"}
	second.Manifest = "different.yaml"
	second.Invocations[0].Path = "/v1/billing/{ticket_id}/notify"
	cfg.Domains = append(cfg.Domains, second)
	if _, err := NewResolver(cfg, []string{"sage"}, []string{"support", "billing"}); err == nil {
		t.Fatal("inconsistent bindings for one logical domain were accepted")
	}
}

func TestResolverRejectsUnregisteredSidecar(t *testing.T) {
	if _, err := NewResolver(testConfig(), nil, []string{"support"}); err == nil {
		t.Fatal("unregistered sidecar was accepted")
	}
}
