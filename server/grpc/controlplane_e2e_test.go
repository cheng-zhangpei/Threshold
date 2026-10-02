package grpc

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"Threshold/pkg/config"
	"Threshold/pkg/dynkey"
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/storage"
	"Threshold/server/controlplane"
	"Threshold/server/fingerprint"
	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/token"

	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// TestControlPlaneClientChangesLiveSecurityPosture is the control-plane
// acceptance test. It deliberately crosses the generated gRPC client/server
// boundary used by adminctl, then checks the live components rather than only
// checking response payloads:
//
//   - an App update replaces the route accepted by StreamPlanner;
//   - a stale revision cannot alter the active route;
//   - a policy-scoped cross-App token is accepted by the runtime verifier;
//   - device registration and removal change connection admission.
func TestControlPlaneClientChangesLiveSecurityPosture(t *testing.T) {
	const bootstrapYAML = `security_runtime:
  enabled: true
  upstream:
    apps:
      - id: app-a
        domains: [a.example]
        paths: [/api/a/*]
        backends: [10.0.1.10:8080]
      - id: app-b
        domains: [b.example]
        paths: [/api/b/*]
        backends: [10.0.2.10:8080]
  cross_app:
    default_policy: deny
    token_secret: control-plane-e2e-secret
    whitelist:
      - from: app-a
        to: app-b
        method: POST
        paths: [/api/b/*]
        token_ttl: 5m
`

	testDir := t.TempDir()
	store, err := storage.NewBoltStore(filepath.Join(testDir, "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	wal, err := storage.NewWAL(filepath.Join(testDir, "wal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wal.Close() })

	fpTree, err := fingerprint.NewTree(store, wal, config.FingerprintConfig{MatchMode: "standard"})
	if err != nil {
		t.Fatal(err)
	}
	tokenStore, err := token.NewStore(store, filepath.Join(testDir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := tokenStore.Generate("control-plane-e2e", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.ParseServerConfig([]byte(bootstrapYAML))
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := security.NewRuntime(cfg.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := runtime.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	versioned, err := storage.NewLocalVersionedStore(store)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := controlplane.NewRuntimeConfigManager(context.Background(), versioned, runtime, cfg.SecurityRuntime)
	if err != nil {
		t.Fatal(err)
	}

	handler := NewHandler(fpTree, nil, nil, nil, nil, nil, nil, nil, nil, nil, tokenStore, runtime, "", nil)
	handler.SetRuntimeConfigManager(manager)
	dynamicKey := dynkey.NewManagerWithSecret("control-plane-mode2-secret", 60, 1)
	t.Cleanup(dynamicKey.Stop)
	handler.SetDynamicKeyManager(dynamicKey)
	signConnection := func(req *pb.ConnectionInit) {
		nonce, proof, signErr := dynamicKey.SignConnection(dynkey.ConnectionFacts{
			UserID: req.UserId, DeviceUUID: req.DeviceUuid, IP: req.Ip,
			OSType: req.OsType, Timestamp: req.Timestamp,
			Protocol: req.Protocol, TargetAddr: req.TargetAddr,
		})
		if signErr != nil {
			t.Fatal(signErr)
		}
		req.AuthMode = dynkey.ConnectionAuthMode
		req.AuthVersion = dynkey.ConnectionAuthVersion
		req.AuthNonce, req.AuthToken = nonce, proof
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := googlegrpc.NewServer()
	pb.RegisterSecurityProxyServer(server, handler)
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
		<-serveDone
	})

	conn, err := googlegrpc.NewClient(listener.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := pb.NewSecurityProxyClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	listed, err := client.ListApps(ctx, &pb.ListAppsRequest{Token: adminToken})
	if err != nil {
		t.Fatal(err)
	}
	if listed.GetReason() != "" || listed.GetVersion() != 1 || len(listed.GetApps()) != 2 {
		t.Fatalf("unexpected initial App snapshot: %#v", listed)
	}

	updated, err := client.UpsertApp(ctx, &pb.UpsertAppRequest{
		Token: adminToken, ExpectedVersion: listed.GetVersion(),
		App: &pb.AppResource{
			Id: "app-b", Domains: []string{"b.example"}, Paths: []string{"/api/b/*"},
			Backends: []string{"10.0.2.20:9090"}, LbPolicy: "round_robin",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.GetSuccess() || updated.GetVersion() != 2 || updated.GetConfigSha256() == "" {
		t.Fatalf("App update failed: %#v", updated)
	}

	planner := runtime.(security.StreamPlanner)
	if _, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.2.10:8080"}); err == nil {
		t.Fatal("old app-b backend is still routable after gRPC update")
	}
	plan, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.2.20:9090"})
	if err != nil || plan.AppID != "app-b" {
		t.Fatalf("new app-b backend is not live: plan=%#v err=%v", plan, err)
	}

	stale, err := client.UpsertApp(ctx, &pb.UpsertAppRequest{
		Token: adminToken, ExpectedVersion: 1,
		App: &pb.AppResource{Id: "app-b", Domains: []string{"b.example"}, Backends: []string{"10.0.2.99:9999"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stale.GetSuccess() || stale.GetReason() == "" {
		t.Fatalf("stale App mutation unexpectedly succeeded: %#v", stale)
	}
	if _, err := planner.PlanStream(&security.StreamRequest{Target: "10.0.2.99:9999"}); err == nil {
		t.Fatal("stale mutation changed the active route")
	}

	issued, err := client.IssueCrossAppToken(ctx, &pb.IssueCrossAppTokenRequest{
		Token: adminToken, FromApp: "app-a", ToApp: "app-b", Path: "/api/b/jobs", Method: "POST",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !issued.GetSuccess() || issued.GetConfigVersion() != 2 || issued.GetCrossAppToken() == "" {
		t.Fatalf("cross-App token issue failed: %#v", issued)
	}
	valid, err := authz.NewTokenManager("control-plane-e2e-secret").Validate(
		issued.GetCrossAppToken(), "app-a", "app-b", "/api/b/jobs", "POST",
	)
	if err != nil || !valid {
		t.Fatalf("issued token is not accepted by runtime verifier: valid=%t err=%v", valid, err)
	}

	const deviceID = "12345678-1234-1234-1234-123456789abc"
	registered, err := client.RegisterDevice(ctx, &pb.RegisterDeviceRequest{
		Token: adminToken, DeviceUuid: deviceID, OsType: "linux", Ip: "192.0.2.10",
	})
	if err != nil || !registered.GetSuccess() {
		t.Fatalf("device registration failed: response=%#v err=%v", registered, err)
	}
	missingProof, err := client.EstablishConnection(ctx, &pb.ConnectionInit{
		UserId: "e2e-user", DeviceUuid: deviceID, OsType: "linux", Ip: "192.0.2.10",
		Timestamp: time.Now().UnixMilli(), Protocol: "tcp", TargetAddr: "10.0.2.20:9090",
	})
	if err != nil || missingProof.GetAccepted() || missingProof.GetReason() != "dynamic key authentication failed" {
		t.Fatalf("connection without dynamic-key proof was not rejected: response=%#v err=%v", missingProof, err)
	}
	admitReq := &pb.ConnectionInit{
		UserId: "e2e-user", DeviceUuid: deviceID, OsType: "linux", Ip: "192.0.2.10",
		Timestamp: time.Now().UnixMilli(), Protocol: "tcp", TargetAddr: "10.0.2.20:9090",
	}
	signConnection(admitReq)
	admitted, err := client.EstablishConnection(ctx, admitReq)
	if err != nil || !admitted.GetAccepted() {
		t.Fatalf("registered device was not admitted: response=%#v err=%v", admitted, err)
	}
	unregistered, err := client.UnregisterDevice(ctx, &pb.UnregisterDeviceRequest{
		Token: adminToken, DeviceUuid: deviceID, OsType: "linux", Ip: "192.0.2.10",
	})
	if err != nil || !unregistered.GetSuccess() {
		t.Fatalf("device removal failed: response=%#v err=%v", unregistered, err)
	}
	rejectReq := &pb.ConnectionInit{
		UserId: "e2e-user", DeviceUuid: deviceID, OsType: "linux", Ip: "192.0.2.10",
		Timestamp: time.Now().UnixMilli(), Protocol: "tcp", TargetAddr: "10.0.2.20:9090",
	}
	signConnection(rejectReq)
	rejected, err := client.EstablishConnection(ctx, rejectReq)
	if err != nil {
		t.Fatal(err)
	}
	if rejected.GetAccepted() {
		t.Fatalf("removed device remained admissible: %#v", rejected)
	}

	unauthorized, err := client.UpsertApp(ctx, &pb.UpsertAppRequest{
		ExpectedVersion: 2, App: &pb.AppResource{Id: "forbidden", Backends: []string{"127.0.0.1:1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if unauthorized.GetSuccess() || unauthorized.GetReason() == "" {
		t.Fatalf("unauthenticated mutation unexpectedly succeeded: %#v", unauthorized)
	}
}
