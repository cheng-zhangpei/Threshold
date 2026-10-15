package security

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	pb "Threshold/pkg/proto/pb"
	"Threshold/server/security/authz"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"google.golang.org/grpc"
)

type dataPathPluginServer struct {
	pb.UnimplementedRuntimePluginServer
	mu               sync.Mutex
	generation       string
	allow            bool
	decides          int
	commits          int
	aborts           int
	rejectGeneration string
	lastRequest      *pb.PluginDecisionRequest
}

func (s *dataPathPluginServer) GetInfo(context.Context, *pb.PluginInfoRequest) (*pb.PluginInfoReply, error) {
	return &pb.PluginInfoReply{Name: "sage", Version: "test", ApiVersion: runtimeplugin.APIVersion,
		Capabilities: []string{runtimeplugin.TransactionalCapability}}, nil
}
func (s *dataPathPluginServer) Configure(_ context.Context, req *pb.PluginConfigureRequest) (*pb.PluginConfigureReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.GetGeneration() == s.rejectGeneration {
		return &pb.PluginConfigureReply{Ready: false, Reason: "rejected test generation", ActiveGeneration: s.generation}, nil
	}
	s.generation = req.GetGeneration()
	return &pb.PluginConfigureReply{Ready: true, ActiveGeneration: s.generation}, nil
}
func (s *dataPathPluginServer) GetStatus(context.Context, *pb.PluginStatusRequest) (*pb.PluginStatusReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &pb.PluginStatusReply{InstanceId: "sage-support", ActiveGeneration: s.generation, Ready: true}, nil
}
func (s *dataPathPluginServer) Decide(_ context.Context, req *pb.PluginDecisionRequest) (*pb.PluginDecisionReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decides++
	s.lastRequest = req
	decision := pb.PluginDecision_PLUGIN_DECISION_DENY
	transactionID := ""
	if s.allow {
		decision = pb.PluginDecision_PLUGIN_DECISION_ALLOW
		transactionID = fmt.Sprintf("tx-%d", s.decides)
	}
	return &pb.PluginDecisionReply{Decision: decision, Reason: "test policy", TransactionId: transactionID, ActiveGeneration: s.generation}, nil
}
func (s *dataPathPluginServer) Commit(context.Context, *pb.PluginFinalizeRequest) (*pb.PluginFinalizeReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commits++
	return &pb.PluginFinalizeReply{Success: true, ActiveGeneration: s.generation}, nil
}
func (s *dataPathPluginServer) Abort(context.Context, *pb.PluginFinalizeRequest) (*pb.PluginFinalizeReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aborts++
	return &pb.PluginFinalizeReply{Success: true, ActiveGeneration: s.generation}, nil
}

func startDataPathPlugin(t *testing.T, plugin *dataPathPluginServer) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterRuntimePluginServer(server, plugin)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return listener.Addr().String()
}

func startPluginBackend(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count := &atomic.Int32{}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})
	return listener.Addr().String(), count
}

func pluginRuntimeConfig(endpoint, backend string) RuntimeConfig {
	return RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{ID: "support", Domains: []string{"support.example"},
			Paths: []string{"/v1/support/*"}, Backends: []string{backend}}}},
		Authz: &authz.AuthzConfig{DefaultPolicy: "deny"},
		// Tests exercise the same integration path as production: the plugin
		// receives its endpoint and timeout through a transactional sidecar
		// binding rather than from its own semantic configuration.
		Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{
			Name: "sage-runtime", Type: "runtime_plugin", Endpoint: endpoint, Transport: "insecure",
			Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 1000,
		}}},
		RuntimePlugins: &runtimeplugin.Config{Enabled: true, FailClosed: true, Plugins: []runtimeplugin.Spec{{
			Name: "sage-support", Sidecar: "sage-runtime", Kind: "sage", Enabled: true,
			FailClosed: true, Generation: "domain-v1", ConfigFormat: "yaml", CommitMode: runtimeplugin.CommitBeforeEffect,
			Scope: runtimeplugin.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Operations: []runtimeplugin.OperationSpec{{Method: "POST", Path: "/v1/support/{ticket}/send", Namespace: "ops", Name: "send_slack",
				Params: map[string]string{"ticket": "path.ticket", "channel": "body.channel"}}},
		}}},
	}
}

func pluginHTTPRequest(backend string) *ForwardRequest {
	body := `{"channel":"external"}`
	raw := fmt.Sprintf("POST /v1/support/T1/send HTTP/1.1\r\nHost: support.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	return &ForwardRequest{ConnID: "conn-1", DeviceUUID: "device-1", Target: backend, RawPayload: []byte(raw)}
}

func TestExternalRuntimePluginAllowCommitsBeforeBackend(t *testing.T) {
	plugin := &dataPathPluginServer{allow: true}
	backend, count := startPluginBackend(t)
	runtime, err := NewRuntime(pluginRuntimeConfig(startDataPathPlugin(t, plugin), backend))
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	response := runtime.Process(pluginHTTPRequest(backend))
	if response.Err != nil {
		t.Fatal(response.Err)
	}
	plugin.mu.Lock()
	defer plugin.mu.Unlock()
	if plugin.decides != 1 || plugin.commits != 1 || plugin.aborts != 0 || count.Load() != 1 {
		t.Fatalf("decide=%d commit=%d abort=%d backend=%d", plugin.decides, plugin.commits, plugin.aborts, count.Load())
	}
}

func TestExternalRuntimePluginDenyNeverReachesBackend(t *testing.T) {
	plugin := &dataPathPluginServer{allow: false}
	backend, count := startPluginBackend(t)
	runtime, err := NewRuntime(pluginRuntimeConfig(startDataPathPlugin(t, plugin), backend))
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	response := runtime.Process(pluginHTTPRequest(backend))
	if response.Err == nil || count.Load() != 0 {
		t.Fatalf("response=%#v backend=%d", response, count.Load())
	}
}

func TestExternalRuntimePluginRequiresTransactionalSidecarBinding(t *testing.T) {
	base := pluginRuntimeConfig("127.0.0.1:1", "127.0.0.1:2")
	cases := []struct {
		name   string
		mutate func(*RuntimeConfig)
		want   string
	}{
		{
			name:   "missing sidecar reference",
			mutate: func(cfg *RuntimeConfig) { cfg.RuntimePlugins.Plugins[0].Sidecar = "" },
			want:   "sidecar is required",
		},
		{
			name:   "wrong sidecar type",
			mutate: func(cfg *RuntimeConfig) { cfg.Sidecars.Sidecars[0].Type = "grpc" },
			want:   "want runtime_plugin",
		},
		{
			name:   "wrong sidecar stage",
			mutate: func(cfg *RuntimeConfig) { cfg.Sidecars.Sidecars[0].Stage = sidecar.StageObserve },
			want:   "want transactional",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := cloneRuntimeConfig(base)
			testCase.mutate(&cfg)
			if _, err := NewRuntime(cfg); err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("NewRuntime error=%v, want %q", err, testCase.want)
			}
		})
	}
}

func TestExternalRuntimePluginStatusIdentifiesOwningSidecar(t *testing.T) {
	plugin := &dataPathPluginServer{allow: true}
	backend, _ := startPluginBackend(t)
	runtime, err := NewRuntime(pluginRuntimeConfig(startDataPathPlugin(t, plugin), backend))
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	statuses := runtime.(RuntimePluginAware).RuntimePlugins()
	if len(statuses) != 1 || statuses[0].Sidecar != "sage-runtime" || statuses[0].Endpoint == "" {
		t.Fatalf("runtime plugin statuses=%#v", statuses)
	}
}

func TestExternalRuntimePluginReloadFailureKeepsOldGeneration(t *testing.T) {
	plugin := &dataPathPluginServer{allow: true, rejectGeneration: "domain-v2"}
	backend, count := startPluginBackend(t)
	endpoint := startDataPathPlugin(t, plugin)
	runtime, err := NewRuntime(pluginRuntimeConfig(endpoint, backend))
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	update := pluginRuntimeConfig(endpoint, backend)
	update.RuntimePlugins.Plugins[0].Generation = "domain-v2"
	if err := runtime.Reload(update); err == nil {
		t.Fatal("rejected external generation was published")
	}
	if response := runtime.Process(pluginHTTPRequest(backend)); response.Err != nil {
		t.Fatalf("old generation no longer serves after failed reload: %v", response.Err)
	}
	if count.Load() != 1 {
		t.Fatalf("backend requests=%d, want 1", count.Load())
	}
}
