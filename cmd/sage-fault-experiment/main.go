// sage-fault-experiment runs controlled failure-closure experiments for the
// Threshold <-> SAGE transaction boundary. The enforcer is intentionally
// in-process so each error boundary is deterministic and inspectable.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

type controlledEnforcer struct {
	mu                       sync.Mutex
	allow                    bool
	decideErr, commitErr     error
	decides, commits, aborts int
}

func (e *controlledEnforcer) Decide(_ context.Context, match sagedomain.Match) (sagedomain.DecisionResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.decides++
	if e.decideErr != nil {
		return sagedomain.DecisionResult{}, e.decideErr
	}
	if !e.allow {
		return sagedomain.DecisionResult{Allowed: false, Reason: "controlled policy denial"}, nil
	}
	return sagedomain.DecisionResult{Allowed: true, Reason: "controlled allow", Token: &sagedomain.DecisionToken{DomainID: match.DomainID, DecisionID: "fault-decision"}}, nil
}
func (e *controlledEnforcer) Commit(context.Context, sagedomain.DecisionToken) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.commits++
	return e.commitErr
}
func (e *controlledEnforcer) Abort(context.Context, sagedomain.DecisionToken) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.aborts++
	return nil
}
func (e *controlledEnforcer) Close() error { return nil }
func (e *controlledEnforcer) snapshot() (int, int, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.decides, e.commits, e.aborts
}

type backend struct {
	address  string
	server   *http.Server
	mu       sync.Mutex
	requests int
}

func startBackend(status int) (*backend, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &backend{address: listener.Addr().String()}
	b.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.requests++
		b.mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte("fault-matrix"))
	})}
	go func() { _ = b.server.Serve(listener) }()
	return b, nil
}
func (b *backend) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.requests }
func (b *backend) close()     { _ = b.server.Close() }

type scenario struct {
	Name, Expected   string
	Enforcer         *controlledEnforcer
	CommitMode       sagedomain.CommitMode
	BackendStatus    int
	BackendAvailable bool
	ExpectBackend    int
	Accept           func(*security.ForwardResponse) bool
}
type result struct {
	Name            string `json:"name"`
	Expected        string `json:"expected"`
	Observed        string `json:"observed"`
	Passed          bool   `json:"passed"`
	BackendRequests int    `json:"backend_requests"`
	Decides         int    `json:"decides"`
	Commits         int    `json:"commits"`
	Aborts          int    `json:"aborts"`
	Reason          string `json:"reason,omitempty"`
}
type report struct {
	SchemaVersion string         `json:"schema_version"`
	GeneratedAt   string         `json:"generated_at"`
	Scenarios     []result       `json:"scenarios"`
	Summary       map[string]int `json:"summary"`
	Limitations   []string       `json:"limitations"`
}

func makeRuntime(backend string, enforcer sagedomain.Enforcer, commitMode sagedomain.CommitMode) (security.Runtime, error) {
	return security.NewRuntime(security.RuntimeConfig{
		Upstream:     &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "support", Domains: []string{"support.example"}, Paths: []string{"/v1/support/*"}, Backends: []string{backend}}}},
		Authz:        &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars:     &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{Name: "sage", Type: "builtin", Stage: sidecar.StageTransactional, Enabled: true}}},
		SAGEDomains:  &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{ID: "fault-domain", Enabled: true, Sidecar: "sage", Manifest: "controlled-fault-manifest", DomainVersion: "v1", CommitMode: commitMode, Scope: sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"}, Invocations: []sagedomain.InvocationSpec{{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send", Params: map[string]string{"channel": "body.channel"}}}}}},
		SAGEEnforcer: enforcer,
	})
}
func request(target string) *security.ForwardRequest {
	body := `{"channel":"external"}`
	raw := fmt.Sprintf("POST /v1/support/send HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	return &security.ForwardRequest{Target: target, RawPayload: []byte(raw)}
}

func main() {
	output := flag.String("output", "", "output JSON path")
	flag.Parse()
	if *output == "" {
		*output = filepath.Join("experiments", "sage_threshold", "raw", "faults_"+time.Now().Format("20060102_150405")+".json")
	}
	cases := []scenario{
		{Name: "策略拒绝在后端前闭合", Expected: "deny; backend=0; no finalize", Enforcer: &controlledEnforcer{allow: false}, BackendStatus: http.StatusOK, BackendAvailable: true, ExpectBackend: 0, Accept: func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "SAGE deny")
		}},
		{Name: "SAGE不可达在后端前闭合", Expected: "deny; backend=0; no finalize", Enforcer: &controlledEnforcer{allow: true, decideErr: fmt.Errorf("controlled sidecar unavailable")}, BackendStatus: http.StatusOK, BackendAvailable: true, ExpectBackend: 0, Accept: func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "SAGE Decide")
		}},
		{Name: "DTFC后端失败保留保守提交", Expected: "backend=0; decide=1; commit=1; abort=0", Enforcer: &controlledEnforcer{allow: true}, CommitMode: sagedomain.CommitModeTaintFirst, BackendAvailable: false, ExpectBackend: 0, Accept: func(r *security.ForwardResponse) bool { return r != nil && r.Err != nil }},
		{Name: "DTFC预提交失败阻止后端", Expected: "backend=0; decide=1; commit=1; abort=0; caller observes error", Enforcer: &controlledEnforcer{allow: true, commitErr: fmt.Errorf("controlled durable pre-commit failure")}, CommitMode: sagedomain.CommitModeTaintFirst, BackendStatus: http.StatusOK, BackendAvailable: true, ExpectBackend: 0, Accept: func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "before backend effect")
		}},
		{Name: "Legacy后提交失败复现不安全窗口", Expected: "backend=1; decide=1; commit=1; abort=0; caller observes error", Enforcer: &controlledEnforcer{allow: true, commitErr: fmt.Errorf("controlled commit failure")}, CommitMode: sagedomain.CommitModeEffectFirstLegacy, BackendStatus: http.StatusOK, BackendAvailable: true, ExpectBackend: 1, Accept: func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "backend effect completed")
		}},
	}
	results := make([]result, 0, len(cases))
	passed := 0
	for _, c := range cases {
		b, err := startBackend(c.BackendStatus)
		if err != nil {
			panic(err)
		}
		if !c.BackendAvailable {
			b.close()
		}
		rt, err := makeRuntime(b.address, c.Enforcer, c.CommitMode)
		if err != nil {
			b.close()
			panic(err)
		}
		response := rt.Process(request(b.address))
		_ = rt.(interface{ Close() error }).Close()
		b.close()
		decides, commits, aborts := c.Enforcer.snapshot()
		observed, reason := "ALLOW", ""
		if response == nil || response.Err != nil {
			observed = "ERROR_OR_DENY"
			if response != nil {
				reason = response.Err.Error()
			}
		}
		ok := c.Accept(response) && b.count() == c.ExpectBackend
		if c.Name == "策略拒绝在后端前闭合" || c.Name == "SAGE不可达在后端前闭合" {
			ok = ok && commits == 0 && aborts == 0
		}
		if c.Name == "DTFC后端失败保留保守提交" || c.Name == "DTFC预提交失败阻止后端" {
			ok = ok && decides == 1 && commits == 1 && aborts == 0
		}
		if c.Name == "Legacy后提交失败复现不安全窗口" {
			ok = ok && decides == 1 && commits == 1 && aborts == 0
		}
		results = append(results, result{Name: c.Name, Expected: c.Expected, Observed: observed, Passed: ok, BackendRequests: b.count(), Decides: decides, Commits: commits, Aborts: aborts, Reason: reason})
		if ok {
			passed++
		}
	}
	r := report{SchemaVersion: "sage-threshold-dtfc-faults-v1", GeneratedAt: time.Now().Format(time.RFC3339Nano), Scenarios: results, Summary: map[string]int{"total": len(results), "passed": passed, "failed": len(results) - passed}, Limitations: []string{"The legacy effect-first case is retained only to reproduce the old post-effect commit window.", "DTFC may retain conservative taint when a backend fails; it does not provide backend exactly-once semantics.", "Controlled in-process faults isolate Threshold ordering; real gRPC availability and recovery are covered separately."}}
	encoded, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(*output, append(encoded, '\n'), 0644); err != nil {
		panic(err)
	}
	fmt.Printf("fault matrix: %d/%d passed; report: %s\n", passed, len(results), *output)
	if passed != len(results) {
		os.Exit(1)
	}
}
