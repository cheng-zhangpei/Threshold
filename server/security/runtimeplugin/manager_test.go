package runtimeplugin

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	pb "Threshold/pkg/proto/pb"
	"google.golang.org/grpc"
)

type fakePluginServer struct {
	pb.UnimplementedRuntimePluginServer
	mu         sync.Mutex
	name       string
	generation string
	decision   pb.PluginDecision
	configured []byte
	last       *pb.PluginDecisionRequest
	commits    int
	aborts     int
}

func (f *fakePluginServer) GetInfo(context.Context, *pb.PluginInfoRequest) (*pb.PluginInfoReply, error) {
	return &pb.PluginInfoReply{Name: f.name, Version: "test", ApiVersion: APIVersion,
		Capabilities: []string{TransactionalCapability}}, nil
}

func (f *fakePluginServer) Configure(_ context.Context, req *pb.PluginConfigureRequest) (*pb.PluginConfigureReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.generation = req.GetGeneration()
	f.configured = append([]byte(nil), req.GetConfiguration()...)
	return &pb.PluginConfigureReply{Ready: true, ActiveGeneration: f.generation}, nil
}

func (f *fakePluginServer) GetStatus(context.Context, *pb.PluginStatusRequest) (*pb.PluginStatusReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.PluginStatusReply{InstanceId: "policy-1", ActiveGeneration: f.generation, Ready: true}, nil
}

func (f *fakePluginServer) Decide(_ context.Context, req *pb.PluginDecisionRequest) (*pb.PluginDecisionReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = req
	return &pb.PluginDecisionReply{Decision: f.decision, Reason: "test", TransactionId: "tx-1", ActiveGeneration: f.generation}, nil
}

func (f *fakePluginServer) Commit(context.Context, *pb.PluginFinalizeRequest) (*pb.PluginFinalizeReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commits++
	return &pb.PluginFinalizeReply{Success: true, ActiveGeneration: f.generation}, nil
}

func (f *fakePluginServer) Abort(context.Context, *pb.PluginFinalizeRequest) (*pb.PluginFinalizeReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aborts++
	return &pb.PluginFinalizeReply{Success: true, ActiveGeneration: f.generation}, nil
}

func startFakePlugin(t *testing.T, fake *fakePluginServer) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterRuntimePluginServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return listener.Addr().String()
}

func validConfig(endpoint, configFile string) *Config {
	return &Config{Enabled: true, FailClosed: true, Plugins: []Spec{{
		Name: "policy-1", Kind: "test-policy", Enabled: true, Endpoint: endpoint, Transport: "insecure",
		TimeoutMS: 1000, FailClosed: true, Generation: "v1", ConfigFile: configFile, ConfigFormat: "yaml",
		CommitMode: CommitBeforeEffect, Scope: ScopeSpec{AppID: "app-a", PathPrefix: "/v1/tools"},
		Operations: []OperationSpec{{Method: "POST", Path: "/v1/tools/{ticket}", Namespace: "ops", Name: "notify",
			Params: map[string]string{"ticket": "path.ticket", "channel": "body.channel", "constant": "literal:trusted"}}},
	}}}
}

func TestManagerActivatesDecidesAndFinalizesOverRealGRPC(t *testing.T) {
	fake := &fakePluginServer{name: "test-policy", decision: pb.PluginDecision_PLUGIN_DECISION_ALLOW}
	endpoint := startFakePlugin(t, fake)
	configFile := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(configFile, []byte("policy: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(validConfig(endpoint, configFile), []string{"app-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	decision, err := manager.Decide(context.Background(), Request{RequestID: "req-1", ConnID: "conn-1", DeviceUUID: "device-1",
		AppID: "app-a", Target: "127.0.0.1:8080", Protocol: "http", Method: "POST", Path: "/v1/tools/T1", Body: []byte(`{"channel":"external"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Bypass || !decision.Allowed || decision.Token == nil || decision.PluginName != "policy-1" {
		t.Fatalf("unexpected decision: %#v", decision)
	}
	if err := manager.Commit(context.Background(), *decision.Token); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if string(fake.configured) != "policy: test\n" || fake.commits != 1 || fake.aborts != 0 {
		t.Fatalf("configured=%q commits=%d aborts=%d", fake.configured, fake.commits, fake.aborts)
	}
	if fake.last.GetContext().GetDeviceUuid() != "device-1" || fake.last.GetOperation().GetNamespace() != "ops" {
		t.Fatalf("unexpected request: %#v", fake.last)
	}
	params := map[string]any{}
	if err := json.Unmarshal([]byte(fake.last.GetOperation().GetParametersJson()), &params); err != nil {
		t.Fatal(err)
	}
	if params["ticket"] != "T1" || params["channel"] != "external" || params["constant"] != "trusted" {
		t.Fatalf("unexpected params: %#v", params)
	}
}

func TestManagerFailClosedInsideScopeAndBypassesOutside(t *testing.T) {
	fake := &fakePluginServer{name: "test-policy", decision: pb.PluginDecision_PLUGIN_DECISION_DENY}
	manager, err := NewManager(validConfig(startFakePlugin(t, fake), ""), []string{"app-a", "app-b"})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	bypass, err := manager.Decide(context.Background(), Request{AppID: "app-b", Method: "POST", Path: "/v1/tools/T1"})
	if err != nil || !bypass.Bypass || !bypass.Allowed {
		t.Fatalf("bypass=%#v err=%v", bypass, err)
	}
	if _, err := manager.Decide(context.Background(), Request{AppID: "app-a", Method: "DELETE", Path: "/v1/tools/T1"}); err == nil || !strings.Contains(err.Error(), "unmodeled") {
		t.Fatalf("unmodeled err=%v", err)
	}
	denied, err := manager.Decide(context.Background(), Request{AppID: "app-a", Method: "POST", Path: "/v1/tools/T1", Body: []byte(`{"channel":"external"}`)})
	if err != nil || denied.Allowed || denied.Bypass {
		t.Fatalf("denied=%#v err=%v", denied, err)
	}
}

func TestValidateConfigRejectsUnsafeAndOverlappingPlugins(t *testing.T) {
	cfg := validConfig("127.0.0.1:1", "")
	cfg.FailClosed = false
	if err := ValidateConfig(cfg, []string{"app-a"}); err == nil {
		t.Fatal("fail-open plugin chain was accepted")
	}
	cfg = validConfig("127.0.0.1:1", "")
	duplicate := cfg.Plugins[0]
	duplicate.Name = "policy-2"
	duplicate.Scope.PathPrefix = "/v1"
	cfg.Plugins = append(cfg.Plugins, duplicate)
	if err := ValidateConfig(cfg, []string{"app-a"}); err == nil || !strings.Contains(err.Error(), "overlapping scopes") {
		t.Fatalf("overlap err=%v", err)
	}
}
