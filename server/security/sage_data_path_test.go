package security

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

type fakeSAGEEnforcer struct {
	mu        sync.Mutex
	allowed   bool
	decides   int
	commits   int
	aborts    int
	last      sagedomain.Match
	decideErr error
	commitErr error
	sequence  []string
}

func (f *fakeSAGEEnforcer) Decide(_ context.Context, match sagedomain.Match) (sagedomain.DecisionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decides++
	f.last = match
	if f.decideErr != nil {
		return sagedomain.DecisionResult{}, f.decideErr
	}
	result := sagedomain.DecisionResult{Allowed: f.allowed, Reason: "test decision"}
	if f.allowed {
		result.Token = &sagedomain.DecisionToken{DomainID: match.DomainID, DecisionID: "decision-1"}
	}
	return result, nil
}
func (f *fakeSAGEEnforcer) Commit(context.Context, sagedomain.DecisionToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commits++
	f.sequence = append(f.sequence, "commit")
	return f.commitErr
}
func (f *fakeSAGEEnforcer) Abort(context.Context, sagedomain.DecisionToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aborts++
	f.sequence = append(f.sequence, "abort")
	return nil
}
func (f *fakeSAGEEnforcer) Close() error { return nil }

type countedBackend struct {
	addr     string
	mu       sync.Mutex
	requests int
	close    func()
}

func startCountedBackend(t *testing.T) *countedBackend {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backend := &countedBackend{addr: listener.Addr().String(), close: func() { _ = listener.Close() }}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			backend.mu.Lock()
			backend.requests++
			backend.mu.Unlock()
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			_ = conn.Close()
		}
	}()
	return backend
}

func (b *countedBackend) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.requests }

func sageRuntimeForTest(t *testing.T, backend string, enforcer sagedomain.Enforcer) Runtime {
	t.Helper()
	rt, err := NewRuntime(RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
			ID: "support", Domains: []string{"support.example"}, Paths: []string{"/v1/support/*"}, Backends: []string{backend},
		}}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{
			Name: "sage", Type: "grpc", Endpoint: "127.0.0.1:50061", Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 50,
		}}},
		SAGEDomains: &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{
			ID: "support", Enabled: true, Sidecar: "sage", Manifest: "unused-in-test.yaml", DomainVersion: "v1",
			Scope: sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Invocations: []sagedomain.InvocationSpec{{Method: "POST", Path: "/v1/support/{ticket_id}/send",
				Agent: "ops", Tool: "send_slack", Params: map[string]string{"ticket_id": "path.ticket_id", "channel": "body.channel"}}},
		}}},
		SAGEEnforcer: enforcer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func sageHTTPRequest(backend, method, requestPath string) *ForwardRequest {
	body := `{"channel":"external"}`
	raw := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", method, requestPath, len(body), body)
	return &ForwardRequest{Target: backend, RawPayload: []byte(raw)}
}

func TestSAGEAllowForwardsAndCommits(t *testing.T) {
	backend := startCountedBackend(t)
	defer backend.close()
	enforcer := &fakeSAGEEnforcer{allowed: true}
	rt := sageRuntimeForTest(t, backend.addr, enforcer)
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(sageHTTPRequest(backend.addr, "POST", "/v1/support/T1/send"))
	if response.Err != nil {
		t.Fatal(response.Err)
	}
	if backend.count() != 1 || enforcer.decides != 1 || enforcer.commits != 1 || enforcer.aborts != 0 {
		t.Fatalf("backend=%d decide=%d commit=%d abort=%d", backend.count(), enforcer.decides, enforcer.commits, enforcer.aborts)
	}
	if enforcer.last.Tool != "send_slack" || enforcer.last.Params["ticket_id"] != "T1" {
		t.Fatalf("unexpected binding: %#v", enforcer.last)
	}
}

func TestSAGEDenyNeverReachesBackend(t *testing.T) {
	backend := startCountedBackend(t)
	defer backend.close()
	enforcer := &fakeSAGEEnforcer{allowed: false}
	rt := sageRuntimeForTest(t, backend.addr, enforcer)
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(sageHTTPRequest(backend.addr, "POST", "/v1/support/T1/send"))
	if response.Err == nil || !strings.Contains(response.Err.Error(), "SAGE deny") {
		t.Fatalf("response=%#v", response)
	}
	if backend.count() != 0 || enforcer.commits != 0 || enforcer.aborts != 0 {
		t.Fatalf("backend or finalization occurred")
	}
}

func TestSAGEUnmodeledOperationNeverReachesBackend(t *testing.T) {
	backend := startCountedBackend(t)
	defer backend.close()
	enforcer := &fakeSAGEEnforcer{allowed: true}
	rt := sageRuntimeForTest(t, backend.addr, enforcer)
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(sageHTTPRequest(backend.addr, "DELETE", "/v1/support/T1/send"))
	if response.Err == nil || !strings.Contains(response.Err.Error(), "UNMODELED_OPERATION") {
		t.Fatalf("response=%#v", response)
	}
	if backend.count() != 0 || enforcer.decides != 0 {
		t.Fatalf("unmodeled request escaped")
	}
}

func TestSAGETaintFirstForwardFailureKeepsCommittedState(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	enforcer := &fakeSAGEEnforcer{allowed: true}
	rt := sageRuntimeForTest(t, address, enforcer)
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(sageHTTPRequest(address, "POST", "/v1/support/T1/send"))
	if response.Err == nil {
		t.Fatal("forward failure was not returned")
	}
	if enforcer.decides != 1 || enforcer.commits != 1 || enforcer.aborts != 0 {
		t.Fatalf("decide=%d commit=%d abort=%d", enforcer.decides, enforcer.commits, enforcer.aborts)
	}
}

func TestSAGETaintFirstCommitFailureNeverReachesBackend(t *testing.T) {
	backend := startCountedBackend(t)
	defer backend.close()
	enforcer := &fakeSAGEEnforcer{allowed: true, commitErr: fmt.Errorf("durable store unavailable")}
	rt := sageRuntimeForTest(t, backend.addr, enforcer)
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(sageHTTPRequest(backend.addr, "POST", "/v1/support/T1/send"))
	if response.Err == nil || !strings.Contains(response.Err.Error(), "before backend effect") {
		t.Fatalf("response=%#v", response)
	}
	if backend.count() != 0 || enforcer.commits != 1 || enforcer.aborts != 0 {
		t.Fatalf("backend=%d commit=%d abort=%d", backend.count(), enforcer.commits, enforcer.aborts)
	}
}

func TestSAGETransportFailureFailsClosed(t *testing.T) {
	backend := startCountedBackend(t)
	defer backend.close()
	enforcer := &fakeSAGEEnforcer{decideErr: fmt.Errorf("sidecar unavailable")}
	rt := sageRuntimeForTest(t, backend.addr, enforcer)
	defer rt.(*defaultRuntime).Close()
	response := rt.Process(sageHTTPRequest(backend.addr, "POST", "/v1/support/T1/send"))
	if response.Err == nil || backend.count() != 0 {
		t.Fatalf("response=%#v backend=%d", response, backend.count())
	}
}
