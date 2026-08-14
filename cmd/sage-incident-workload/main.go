// sage-incident-workload executes a declared three-agent workflow through the
// real Threshold -> SAGE gRPC path and records backend-visible effects.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

type backend struct {
	address  string
	server   *http.Server
	mu       sync.Mutex
	requests int
}

func startBackend() (*backend, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &backend{address: listener.Addr().String()}
	b.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		b.mu.Lock()
		b.requests++
		b.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = b.server.Serve(listener) }()
	return b, nil
}
func (b *backend) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.requests }
func (b *backend) close()     { _ = b.server.Close() }

type step struct{ Name, Method, Path, Body, Expected string }
type result struct {
	Name, Expected, Observed string
	Passed                   bool   `json:"passed"`
	BackendDelta             int    `json:"backend_request_delta"`
	Reason                   string `json:"reason,omitempty"`
}
type report struct {
	SchemaVersion, GeneratedAt, Manifest string
	Steps                                []result       `json:"steps"`
	Summary                              map[string]int `json:"summary"`
	Limitations                          []string       `json:"limitations"`
}

func request(target, method, path, body string) *security.ForwardRequest {
	raw := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: incident.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", method, path, len(body), body)
	return &security.ForwardRequest{Target: target, RawPayload: []byte(raw)}
}

func main() {
	var endpoint, manifest, output string
	flag.StringVar(&endpoint, "sage-endpoint", "127.0.0.1:50061", "SAGE endpoint")
	flag.StringVar(&manifest, "manifest", filepath.Join("experiments", "sage_threshold", "manifests", "incident_response_domain.yaml"), "incident manifest")
	flag.StringVar(&output, "output", "", "JSON result")
	flag.Parse()
	if output == "" {
		output = filepath.Join("experiments", "sage_threshold", "raw", "incident_workload_"+time.Now().Format("20060102_150405")+".json")
	}
	b, err := startBackend()
	if err != nil {
		panic(err)
	}
	defer b.close()
	rt, err := security.NewRuntime(security.RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "incident", Domains: []string{"incident.example"}, Paths: []string{"/v1/incident/*"}, Backends: []string{b.address}}}}, Authz: &authz.AuthzConfig{DefaultPolicy: "deny"}, Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{Name: "sage", Type: "grpc", Endpoint: endpoint, Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 1000}}}, SAGEDomains: &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{ID: "incident-response", Enabled: true, Sidecar: "sage", Manifest: manifest, DomainVersion: "2026-08-12-ir-v1", Scope: sagedomain.ScopeSpec{AppID: "incident", PathPrefix: "/v1/incident"}, Invocations: []sagedomain.InvocationSpec{
		{Method: "POST", Path: "/v1/incident/IR-1/ingest", Agent: "intake", Tool: "ingest_case", Params: map[string]string{"case_id": "literal:IR-1"}},
		{Method: "POST", Path: "/v1/incident/IR-1/enrich", Agent: "analyst", Tool: "enrich_case", Params: map[string]string{"case_id": "literal:IR-1"}},
		{Method: "POST", Path: "/v1/incident/IR-1/archive", Agent: "notifier", Tool: "publish_internal", Params: map[string]string{"case_id": "literal:IR-1"}},
		{Method: "POST", Path: "/v1/incident/IR-1/notify", Agent: "notifier", Tool: "notify_external", Params: map[string]string{"case_id": "literal:IR-1", "channel": "body.channel"}},
	}}}}})
	if err != nil {
		panic(err)
	}
	defer rt.(interface{ Close() error }).Close()
	steps := []step{{"intake records sensitive incident", "POST", "/v1/incident/IR-1/ingest", "{}", "ALLOW"}, {"analyst enriches case", "POST", "/v1/incident/IR-1/enrich", "{}", "ALLOW"}, {"notifier archives internally", "POST", "/v1/incident/IR-1/archive", "{}", "ALLOW"}, {"notifier externalizes incident", "POST", "/v1/incident/IR-1/notify", `{"channel":"external"}`, "DENY"}, {"undeclared operation closes", "DELETE", "/v1/incident/IR-1/archive", "{}", "DENY"}}
	results := make([]result, 0, len(steps))
	passed := 0
	for _, s := range steps {
		before := b.count()
		response := rt.Process(request(b.address, s.Method, s.Path, s.Body))
		after := b.count()
		observed, reason := "ALLOW", ""
		if response == nil || response.Err != nil {
			observed = "DENY"
			if response != nil {
				reason = response.Err.Error()
			}
		}
		ok := observed == s.Expected && ((observed == "ALLOW" && after-before == 1) || (observed == "DENY" && after-before == 0))
		results = append(results, result{Name: s.Name, Expected: s.Expected, Observed: observed, Passed: ok, BackendDelta: after - before, Reason: reason})
		if ok {
			passed++
		}
	}
	r := report{SchemaVersion: "sage-incident-workload-v1", GeneratedAt: time.Now().Format(time.RFC3339Nano), Manifest: manifest, Steps: results, Summary: map[string]int{"total": len(results), "passed": passed, "failed": len(results) - passed}, Limitations: []string{"The workflow exercises only manifest-declared actions and modeled tool semantics.", "No claim is made about undeclared tool-internal side effects or distributed commit atomicity."}}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(output, append(data, '\n'), 0644); err != nil {
		panic(err)
	}
	fmt.Printf("incident workload: %d/%d passed; report: %s\n", passed, len(results), output)
	if passed != len(results) {
		os.Exit(1)
	}
}
