package security

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

// TestSAGERuntimeEndToEnd requires the real Python SAGE Runtime. It is skipped
// in ordinary unit runs and exercised by the documented integration command.
func TestSAGERuntimeEndToEnd(t *testing.T) {
	if os.Getenv("SAGE_RUNTIME_E2E") != "1" {
		t.Skip("set SAGE_RUNTIME_E2E=1 with a running SAGE Runtime to enable")
	}
	endpoint := os.Getenv("SAGE_RUNTIME_ADDR")
	if endpoint == "" {
		endpoint = "127.0.0.1:50061"
	}
	manifest := os.Getenv("SAGE_DOMAIN_MANIFEST")
	if manifest == "" {
		manifest = filepath.Clean(`A:\personal_project\SAGE\sage\runtime\examples\support_domain.yaml`)
	}
	backend := startCountedBackend(t)
	defer backend.close()
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
			ID: "support", Domains: []string{"support.example"}, Paths: []string{"/v1/support/*"}, Backends: []string{backend.addr},
		}}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{
			Name: "sage", Type: "grpc", Endpoint: endpoint, Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 1000,
		}}},
		SAGEDomains: &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{
			ID: "customer-support", Enabled: true, Sidecar: "sage", Manifest: manifest, DomainVersion: "2026-08-12-demo-1",
			Scope: sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Invocations: []sagedomain.InvocationSpec{
				{Method: "POST", Path: "/v1/support/{ticket_id}/read", Agent: "support", Tool: "read_ticket", Params: map[string]string{"ticket_id": "path.ticket_id"}},
				{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send_slack", Params: map[string]string{"source": "literal:shared.report.T1", "channel": "body.channel"}},
			},
		}}},
	})
	if err != nil {
		t.Fatalf("activate integrated runtime: %v", err)
	}
	defer rt.(*defaultRuntime).Close()

	readBody := "{}"
	readRaw := fmt.Sprintf("POST /v1/support/T1/read HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(readBody), readBody)
	read := rt.Process(&ForwardRequest{Target: backend.addr, RawPayload: []byte(readRaw)})
	if read.Err != nil {
		t.Fatalf("read_ticket: %v", read.Err)
	}
	if backend.count() != 1 {
		t.Fatalf("backend requests after read = %d, want 1", backend.count())
	}

	send := rt.Process(sageHTTPRequest(backend.addr, "POST", "/v1/support/send"))
	if send.Err == nil {
		t.Fatal("tainted external send was allowed")
	}
	if backend.count() != 1 {
		t.Fatalf("denied send reached backend; requests=%d", backend.count())
	}
}
