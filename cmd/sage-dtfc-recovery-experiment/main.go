// sage-dtfc-recovery-experiment executes one half of a cross-process DTFC
// recovery test. A wrapper restarts the SAGE sidecar between prepare and verify.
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
	address string
	server  *http.Server
	mu      sync.Mutex
	count   int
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
		b.count++
		b.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = b.server.Serve(listener) }()
	return b, nil
}
func (b *backend) requests() int { b.mu.Lock(); defer b.mu.Unlock(); return b.count }
func (b *backend) close()        { _ = b.server.Close() }

func request(target, path, body string) *security.ForwardRequest {
	raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
	return &security.ForwardRequest{Target: target, RawPayload: []byte(raw)}
}

func main() {
	phase := flag.String("phase", "", "prepare or verify")
	endpoint := flag.String("sage-endpoint", "127.0.0.1:50061", "SAGE endpoint")
	manifest := flag.String("manifest", filepath.Clean(`A:\personal_project\SAGE\sage\runtime\examples\support_domain.yaml`), "confirmed manifest")
	output := flag.String("output", "", "phase result JSON")
	flag.Parse()
	if *phase != "prepare" && *phase != "verify" {
		panic("-phase must be prepare or verify")
	}
	b, err := startBackend()
	if err != nil {
		panic(err)
	}
	defer b.close()
	rt, err := security.NewRuntime(security.RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "support", Domains: []string{"support.example"}, Paths: []string{"/v1/support/*"}, Backends: []string{b.address}}}},
		Authz:    &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{Name: "sage", Type: "grpc", Endpoint: *endpoint, Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 1000}}},
		SAGEDomains: &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{ID: "customer-support", Enabled: true, Sidecar: "sage", Manifest: *manifest, DomainVersion: "2026-08-12-demo-1", CommitMode: sagedomain.CommitModeTaintFirst, Scope: sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"}, Invocations: []sagedomain.InvocationSpec{
			{Method: "POST", Path: "/v1/support/{ticket_id}/read", Agent: "support", Tool: "read_ticket", Params: map[string]string{"ticket_id": "path.ticket_id"}},
			{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send_slack", Params: map[string]string{"source": "literal:shared.report.T1", "channel": "body.channel"}},
		}}}},
	})
	if err != nil {
		panic(err)
	}
	defer rt.(interface{ Close() error }).Close()
	path, body, expected := "/v1/support/T1/read", `{}`, "ALLOW"
	if *phase == "verify" {
		path, body, expected = "/v1/support/send", `{"channel":"external"}`, "DENY"
	}
	before := b.requests()
	response := rt.Process(request(b.address, path, body))
	after := b.requests()
	observed, reason := "ALLOW", ""
	if response == nil || response.Err != nil {
		observed = "DENY"
		if response != nil {
			reason = response.Err.Error()
		}
	}
	passed := observed == expected && ((*phase == "prepare" && after-before == 1) || (*phase == "verify" && after-before == 0))
	report := map[string]any{"schema_version": "sage-dtfc-recovery-phase-v1", "generated_at": time.Now().Format(time.RFC3339Nano), "phase": *phase, "expected": expected, "observed": observed, "backend_request_delta": after - before, "passed": passed, "reason": reason}
	data, _ := json.MarshalIndent(report, "", " ")
	if *output != "" {
		_ = os.MkdirAll(filepath.Dir(*output), 0755)
		if err := os.WriteFile(*output, append(data, '\n'), 0644); err != nil {
			panic(err)
		}
	}
	fmt.Printf("DTFC recovery %s: passed=%v observed=%s backend_delta=%d\n", *phase, passed, observed, after-before)
	if !passed {
		os.Exit(1)
	}
}
