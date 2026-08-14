package grpc

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/storage"
	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"Threshold/server/token"
)

type statusTestEnforcer struct{}

func (statusTestEnforcer) Decide(context.Context, sagedomain.Match) (sagedomain.DecisionResult, error) {
	return sagedomain.DecisionResult{}, nil
}
func (statusTestEnforcer) Commit(context.Context, sagedomain.DecisionToken) error { return nil }
func (statusTestEnforcer) Abort(context.Context, sagedomain.DecisionToken) error  { return nil }
func (statusTestEnforcer) Close() error                                           { return nil }

func newStatusTestRuntime(t *testing.T) security.Runtime {
	t.Helper()
	runtime, err := security.NewRuntime(security.RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
			ID: "support", Domains: []string{"support.example"}, Backends: []string{"127.0.0.1:18080"},
		}}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars: &sidecar.Config{Enabled: true, Sidecars: []sidecar.Spec{{
			Name: "sage", Type: "grpc", Endpoint: "127.0.0.1:50061", Stage: sidecar.StageTransactional, Enabled: true,
		}}},
		SAGEDomains: &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{
			ID: "support-domain", Enabled: true, Sidecar: "sage", Manifest: "support.yaml", DomainVersion: "v1",
			Scope:       sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Invocations: []sagedomain.InvocationSpec{{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send"}},
		}}},
		SAGEEnforcer: statusTestEnforcer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return runtime
}

func newStatusTestHandler(t *testing.T, runtime security.Runtime) (*Handler, string, func()) {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.NewBoltStore(filepath.Join(dir, "status.db"))
	if err != nil {
		t.Fatal(err)
	}
	tokenStore, err := token.NewStore(store, filepath.Join(dir, "keys"))
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	adminToken, _, err := tokenStore.Generate("admin", time.Hour)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	return &Handler{runtime: runtime, TokenStore: tokenStore}, adminToken, func() { store.Close() }
}

func TestGetSecurityRuntimeStatusRequiresAdminToken(t *testing.T) {
	runtime := newStatusTestRuntime(t)
	defer runtime.(interface{ Close() error }).Close()
	handler, _, cleanup := newStatusTestHandler(t, runtime)
	defer cleanup()
	response, err := handler.GetSecurityRuntimeStatus(context.Background(), &pb.GetSecurityRuntimeStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if response.Enabled || response.Reason == "" {
		t.Fatalf("response = %#v", response)
	}
}

func TestGetSecurityRuntimeStatusShowsReadyAndStale(t *testing.T) {
	runtime := newStatusTestRuntime(t)
	defer runtime.(interface{ Close() error }).Close()
	handler, adminToken, cleanup := newStatusTestHandler(t, runtime)
	defer cleanup()
	statusResponse, err := handler.GetSecurityRuntimeStatus(context.Background(), &pb.GetSecurityRuntimeStatusRequest{Token: adminToken})
	if err != nil {
		t.Fatal(err)
	}
	if !statusResponse.Enabled || len(statusResponse.Sidecars) != 1 || len(statusResponse.SageDomains) != 1 || statusResponse.SageDomains[0].State != "READY" {
		t.Fatalf("ready response = %#v", statusResponse)
	}
	if err := runtime.Reload(security.RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
		ID: "support", Domains: []string{"support.example"}, Backends: []string{"127.0.0.1:18081"},
	}}}}); err != nil {
		t.Fatal(err)
	}
	statusResponse, err = handler.GetSecurityRuntimeStatus(context.Background(), &pb.GetSecurityRuntimeStatusRequest{Token: adminToken})
	if err != nil {
		t.Fatal(err)
	}
	if statusResponse.SageDomains[0].State != "STALE" || statusResponse.SageDomains[0].Reason == "" {
		t.Fatalf("stale response = %#v", statusResponse)
	}
}
