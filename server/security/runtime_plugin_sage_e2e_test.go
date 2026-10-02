package security

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"Threshold/server/security/authz"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

// TestSAGERuntimePluginAdapterEndToEnd exercises the real Python SAGE Runtime
// through the generic RuntimePlugin adapter. Ordinary unit runs skip it.
func TestSAGERuntimePluginAdapterEndToEnd(t *testing.T) {
	if os.Getenv("SAGE_RUNTIME_PLUGIN_E2E") != "1" {
		t.Skip("set SAGE_RUNTIME_PLUGIN_E2E=1 with SAGE Runtime and adapter running")
	}
	endpoint := os.Getenv("SAGE_RUNTIME_PLUGIN_ADDR")
	if endpoint == "" {
		endpoint = "127.0.0.1:50062"
	}
	manifest := os.Getenv("SAGE_DOMAIN_MANIFEST")
	if manifest == "" {
		manifest = filepath.Clean(`A:\personal_project\SAGE\sage\runtime\examples\support_domain.yaml`)
	}
	backend, count := startPluginBackend(t)
	runtime, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "support", Domains: []string{"support.example"},
			Paths: []string{"/v1/support/*"}, Backends: []string{backend}}}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
		// The real adapter is registered as the SAGE Runtime sidecar. The plugin
		// configuration below therefore contains policy binding only, while the
		// sidecar owns network location, transport and timeout.
		Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{
			Name: "sage-runtime", Type: "runtime_plugin", Endpoint: endpoint, Transport: "insecure",
			Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 2000,
		}}},
		RuntimePlugins: &runtimeplugin.Config{Enabled: true, FailClosed: true, Plugins: []runtimeplugin.Spec{{
			Name: "sage-support", Sidecar: "sage-runtime", Kind: "sage", Enabled: true,
			FailClosed: true, Generation: "2026-08-12-demo-1", ConfigFile: manifest, ConfigFormat: "yaml",
			CommitMode: runtimeplugin.CommitBeforeEffect, Scope: runtimeplugin.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Operations: []runtimeplugin.OperationSpec{
				{Method: "POST", Path: "/v1/support/{ticket_id}/read", Namespace: "support", Name: "read_ticket",
					Params: map[string]string{"ticket_id": "path.ticket_id"}},
				{Method: "POST", Path: "/v1/support/send", Namespace: "ops", Name: "send_slack",
					Params: map[string]string{"source": "literal:shared.report.T1", "channel": "body.channel"}},
			},
		}}},
	})
	if err != nil {
		t.Fatalf("activate RuntimePlugin SAGE path: %v", err)
	}
	defer runtime.(*defaultRuntime).Close()

	readBody := `{}`
	readRaw := fmt.Sprintf("POST /v1/support/T1/read HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(readBody), readBody)
	if response := runtime.Process(&ForwardRequest{ConnID: "read", DeviceUUID: "device", Target: backend, RawPayload: []byte(readRaw)}); response.Err != nil {
		t.Fatalf("read_ticket: %v", response.Err)
	}
	if count.Load() != 1 {
		t.Fatalf("backend requests after read=%d, want 1", count.Load())
	}

	sendBody := `{"channel":"external"}`
	sendRaw := fmt.Sprintf("POST /v1/support/send HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(sendBody), sendBody)
	if response := runtime.Process(&ForwardRequest{ConnID: "send", DeviceUUID: "device", Target: backend, RawPayload: []byte(sendRaw)}); response.Err == nil {
		t.Fatal("tainted send_slack was allowed")
	}
	if count.Load() != 1 {
		t.Fatalf("denied send reached backend; requests=%d", count.Load())
	}
}
