package grpc

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/config"
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/storage"
	"Threshold/pkg/types"
	"Threshold/server/alert"
	"Threshold/server/decision"
	v2 "Threshold/server/decision/v2"
	"Threshold/server/output"
	"Threshold/server/portrait"
	"Threshold/server/router/router_v1"
	"Threshold/server/security"
	"Threshold/server/token"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// Uses real gRPC, Runtime HTTP Adapter, Sender and HTTP backend. Session
// authentication is seeded here; dynamic-key and mTLS admission are separately
// exercised by existing control-plane and transport tests.
func TestPortraitControlChangesRealBackendAdmission(t *testing.T) {
	var effects atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { effects.Add(1); fmt.Fprint(w, "real-backend") }))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")
	parsed, err := config.ParseServerConfig([]byte(fmt.Sprintf("security_runtime:\n  enabled: true\n  upstream:\n    apps:\n      - id: app\n        domains: [backend.test]\n        paths: ['/*']\n        backends: ['%s']\n", target)))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := security.NewRuntime(parsed.SecurityRuntime.ToSecurityRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.(interface{ Close() error }).Close()
	db, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ps := portrait.NewStore(db)
	engine := v2.NewDefaultEngine(ps)
	analyzer := decision.NewAsyncAnalyzer(engine, ps, alert.NewAlertQueue(), 32)
	defer analyzer.Stop()
	tokens, err := token.NewStore(db, filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	tk, _, err := tokens.Generate("operator", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	buffer := output.NewOutputBuffer()
	defer buffer.Stop()
	router := router_v1.NewRouter(router_v1.NewOperationRiskTable(), buffer, nil, 1, 16)
	defer router.Shutdown()
	h := NewHandler(nil, engine, router, nil, buffer, nil, ps, nil, nil, nil, tokens, rt, "", nil)
	h.SetPortraitAnalyzer(analyzer)
	h.connections["session"] = &types.ConnectionContext{ConnectionID: "session", UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now(), TargetAddr: target, Protocol: "http"}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := googlegrpc.NewServer()
	pb.RegisterSecurityProxyServer(srv, h)
	pb.RegisterPortraitControlServer(srv, &portraitControl{handler: h})
	go srv.Serve(lis)
	defer srv.Stop()
	conn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	proxy := pb.NewSecurityProxyClient(conn)
	control := pb.NewPortraitControlClient(conn)
	for _, badToken := range []string{"", "invalid"} {
		if _, err := control.ListPostures(ctx, &pb.PortraitListRequest{Token: badToken}); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unauthorized list accepted: %v", err)
		}
		if _, err := control.ClearPosture(ctx, &pb.PortraitClearRequest{Token: badToken, Scope: "device", Subject: "device", ExpectedGeneration: 1}); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("unauthorized clear accepted: %v", err)
		}
	}
	send := func(method string) *pb.ProxyResponse {
		t.Helper()
		stream, err := proxy.ProxyStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Send(&pb.ProxyRequest{ConnectionId: "session", UserId: "user", DeviceUuid: "device", Timestamp: time.Now().UnixMilli(), RawHttpRequest: []byte(method + " /objects HTTP/1.1\r\nHost: backend.test\r\nContent-Length: 0\r\n\r\n")}); err != nil {
			t.Fatal(err)
		}
		response, err := stream.Recv()
		if err != nil {
			t.Fatal(err)
		}
		stream.CloseSend()
		return response
	}
	for i := 0; i < 3; i++ {
		if r := send("DELETE"); r.Status != pb.Status_OK || !strings.Contains(string(r.RawHttpResponse), "real-backend") {
			t.Fatalf("backend request failed: %+v", r)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, blocked := analyzer.Blocked("user", "device"); blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("finding did not arrive")
		}
		time.Sleep(time.Millisecond)
	}
	if r := send("GET"); r.Status != pb.Status_BLOCKED {
		t.Fatalf("blocked request reached runtime: %+v", r)
	}
	if effects.Load() != 3 {
		t.Fatalf("effects=%d want=3", effects.Load())
	}
	listed, err := control.ListPostures(ctx, &pb.PortraitListRequest{Token: tk})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Postures) != 1 || listed.Postures[0].RuleId != "HARD_BULK_DELETE" || listed.Postures[0].Action != "BLOCK_DEVICE" {
		t.Fatalf("unexpected posture: %+v", listed)
	}
	p := listed.Postures[0]
	if _, err := control.ClearPosture(ctx, &pb.PortraitClearRequest{Token: tk, Scope: "invalid", Subject: "device", ExpectedGeneration: p.Generation}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid scope accepted: %v", err)
	}
	if _, err := control.ClearPosture(ctx, &pb.PortraitClearRequest{Token: tk, Scope: "device", Subject: "device", ExpectedGeneration: p.Generation + 1}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("stale clear accepted")
	}
	if _, err := control.ClearPosture(ctx, &pb.PortraitClearRequest{Token: tk, Scope: "device", Subject: "device", ExpectedGeneration: p.Generation}); err != nil {
		t.Fatal(err)
	}
	if r := send("GET"); r.Status != pb.Status_OK {
		t.Fatalf("clear did not restore backend admission: %+v", r)
	}
	if effects.Load() != 4 {
		t.Fatalf("effects=%d want=4", effects.Load())
	}
	if err := ps.BlacklistDevice("device", "explicit operator blacklist"); err != nil {
		t.Fatal(err)
	}
	if r := send("GET"); r.Status != pb.Status_BLOCKED || effects.Load() != 4 {
		t.Fatal("clearing async posture bypassed administrator blacklist")
	}
}
