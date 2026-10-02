package grpc

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/storage"
	"Threshold/pkg/types"
	"Threshold/server/alert"
	"Threshold/server/decision"
	decisionv2 "Threshold/server/decision/v2"
	"Threshold/server/dispatch"
	"Threshold/server/output"
	"Threshold/server/portrait"
	router_v1 "Threshold/server/router/router_v1"
	"Threshold/server/security"

	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type singleProxyStream struct {
	ctx       context.Context
	request   *pb.ProxyRequest
	received  bool
	responses []*pb.ProxyResponse
}

func (s *singleProxyStream) Send(response *pb.ProxyResponse) error {
	s.responses = append(s.responses, response)
	return nil
}

func (s *singleProxyStream) Recv() (*pb.ProxyRequest, error) {
	if s.received {
		return nil, io.EOF
	}
	s.received = true
	return s.request, nil
}

func (s *singleProxyStream) SetHeader(metadata.MD) error  { return nil }
func (s *singleProxyStream) SendHeader(metadata.MD) error { return nil }
func (s *singleProxyStream) SetTrailer(metadata.MD)       {}
func (s *singleProxyStream) Context() context.Context     { return s.ctx }
func (s *singleProxyStream) SendMsg(any) error            { return nil }
func (s *singleProxyStream) RecvMsg(any) error            { return nil }

var _ pb.SecurityProxy_ProxyStreamServer = (*singleProxyStream)(nil)
var _ googlegrpc.ServerStream = (*singleProxyStream)(nil)

type countingOperationRuntime struct {
	calls atomic.Int32
}

func (r *countingOperationRuntime) Process(*security.ForwardRequest) *security.ForwardResponse {
	r.calls.Add(1)
	return &security.ForwardResponse{Payload: []byte("runtime-response")}
}

func (r *countingOperationRuntime) Reload(security.RuntimeConfig) error { return nil }

// TestProxyStreamRuntimeHasSingleBackendEffect guards the historical bug in
// which ProxyStream published to OutputBuffer's Sender and then called the
// Runtime Adapter, allowing one logical request to reach the backend twice.
func TestProxyStreamRuntimeHasSingleBackendEffect(t *testing.T) {
	var legacyBackendCalls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		legacyBackendCalls.Add(1)
	}))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "http://")

	outputBuffer := output.NewOutputBuffer()
	defer outputBuffer.Stop()
	router := router_v1.NewRouter(router_v1.NewOperationRiskTable(), outputBuffer, nil, 1, 8)
	defer router.Shutdown()
	dispatcher := dispatch.NewDispatchManager(dispatch.DispatcherConfig{
		Policy: dispatch.PoolPolicy{MinWorkers: 1, MaxWorkers: 1, MaxQueueSize: 8},
		DecisionFn: func(*types.ConnectionContext, []*types.ConnectionSummary, types.RiskLevel) *types.Decision {
			return &types.Decision{Action: types.ALLOW, Reason: "test allow", RuleID: "TEST"}
		},
	}, outputBuffer, alert.NewAlertQueue())
	defer dispatcher.Shutdown()
	runtime := &countingOperationRuntime{}
	handler := NewHandler(nil, nil, router, nil, outputBuffer, nil, nil, nil, dispatcher, nil, nil, runtime, "", nil)
	handler.connections["conn-1"] = &types.ConnectionContext{
		ConnectionID: "conn-1", DeviceUUID: "device-1", UserID: "user-1", Protocol: "http", TargetAddr: target,
	}
	stream := &singleProxyStream{
		ctx: context.Background(),
		request: &pb.ProxyRequest{
			ConnectionId: "conn-1", DeviceUuid: "device-1", UserId: "user-1",
			Timestamp:      time.Now().UnixMilli(),
			RawHttpRequest: []byte("POST /api/vms/start HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
		},
	}
	if err := handler.ProxyStream(stream); err != io.EOF {
		t.Fatalf("ProxyStream error=%v, want EOF", err)
	}
	if runtime.calls.Load() != 1 {
		t.Fatalf("Runtime calls=%d, want exactly one", runtime.calls.Load())
	}
	if len(stream.responses) != 1 || stream.responses[0].GetStatus() != pb.Status_OK || string(stream.responses[0].GetRawHttpResponse()) != "runtime-response" {
		t.Fatalf("unexpected response: %#v", stream.responses)
	}
	// Give a mistakenly queued legacy Sender enough time to hit the backend.
	time.Sleep(100 * time.Millisecond)
	if legacyBackendCalls.Load() != 0 {
		t.Fatalf("legacy Sender also executed the request %d time(s)", legacyBackendCalls.Load())
	}
	if outputBuffer.Len() != 1 {
		t.Fatalf("approved operation was not retained for PullApproved: len=%d", outputBuffer.Len())
	}
}

func TestProxyStreamRejectsIdentitySwitchBeforeRuntime(t *testing.T) {
	runtime := &countingOperationRuntime{}
	handler := NewHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, runtime, "", nil)
	handler.connections["conn-1"] = &types.ConnectionContext{
		ConnectionID: "conn-1", DeviceUUID: "device-1", UserID: "user-1", Protocol: "http",
	}
	stream := &singleProxyStream{
		ctx: context.Background(),
		request: &pb.ProxyRequest{
			ConnectionId: "conn-1", DeviceUuid: "device-2", UserId: "user-1",
			RawHttpRequest: []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"),
		},
	}
	if err := handler.ProxyStream(stream); err != io.EOF {
		t.Fatalf("ProxyStream error=%v, want EOF", err)
	}
	if runtime.calls.Load() != 0 {
		t.Fatalf("Runtime was called %d time(s) for an identity switch", runtime.calls.Load())
	}
	if len(stream.responses) != 1 || stream.responses[0].GetStatus() != pb.Status_BLOCKED {
		t.Fatalf("identity switch was not blocked: %#v", stream.responses)
	}
}

// TestPortraitV2BlocksThirdDeleteOnRealRuntimePath proves that three completed
// operations can asynchronously materialize a posture which blocks a later
// operation without delaying the triggering request.
func TestPortraitV2AsyncFindingBlocksSubsequentRequest(t *testing.T) {
	store, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	portraitStore := portrait.NewStore(store)
	engine := decisionv2.NewDefaultEngine(portraitStore)
	analyzer := decision.NewAsyncAnalyzer(engine, portraitStore, alert.NewAlertQueue(), 16)
	outputBuffer := output.NewOutputBuffer()
	defer outputBuffer.Stop()
	router := router_v1.NewRouter(router_v1.NewOperationRiskTable(), outputBuffer, nil, 1, 8)
	defer router.Shutdown()
	dispatcher := dispatch.NewDispatchManager(dispatch.DispatcherConfig{
		Policy:     dispatch.PoolPolicy{MinWorkers: 1, MaxWorkers: 1, MaxQueueSize: 8},
		Store:      store,
		DecisionFn: engine.Evaluate,
	}, outputBuffer, alert.NewAlertQueue())
	defer dispatcher.Shutdown()

	runtime := &countingOperationRuntime{}
	handler := NewHandler(nil, engine, router, nil, outputBuffer, nil, portraitStore, nil, dispatcher, nil, nil, runtime, "", nil)
	handler.SetPortraitAnalyzer(analyzer)
	handler.connections["conn-delete"] = &types.ConnectionContext{
		ConnectionID: "conn-delete", DeviceUUID: "device-delete", UserID: "user-delete",
		Protocol: "http", TargetAddr: "backend.invalid:80", ConnectedAt: time.Now(),
	}

	for requestNumber := 1; requestNumber <= 3; requestNumber++ {
		stream := &singleProxyStream{
			ctx: context.Background(),
			request: &pb.ProxyRequest{
				ConnectionId: "conn-delete", DeviceUuid: "device-delete", UserId: "user-delete",
				Timestamp:      time.Now().UnixMilli(),
				RawHttpRequest: []byte("DELETE /api/cloud/public/images/42 HTTP/1.1\r\nHost: backend.invalid\r\nContent-Length: 0\r\n\r\n"),
			},
		}
		if err := handler.ProxyStream(stream); err != io.EOF {
			t.Fatalf("request %d ProxyStream error=%v, want EOF", requestNumber, err)
		}
		if len(stream.responses) != 1 {
			t.Fatalf("request %d responses=%#v", requestNumber, stream.responses)
		}
		wantStatus := pb.Status_OK
		if got := stream.responses[0].GetStatus(); got != wantStatus {
			t.Fatalf("request %d status=%s reason=%q, want %s", requestNumber, got, stream.responses[0].GetReason(), wantStatus)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, blocked := analyzer.Blocked("user-delete", "device-delete"); blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("asynchronous analyzer did not materialize a blocked posture")
		}
		time.Sleep(time.Millisecond)
	}
	blockedStream := &singleProxyStream{ctx: context.Background(), request: &pb.ProxyRequest{
		ConnectionId: "conn-delete", DeviceUuid: "device-delete", UserId: "user-delete", Timestamp: time.Now().UnixMilli(),
		RawHttpRequest: []byte("GET /health HTTP/1.1\r\nHost: backend.invalid\r\n\r\n"),
	}}
	if err := handler.ProxyStream(blockedStream); err != io.EOF {
		t.Fatal(err)
	}
	if len(blockedStream.responses) != 1 || blockedStream.responses[0].GetStatus() != pb.Status_BLOCKED {
		t.Fatalf("subsequent request did not observe asynchronous posture: %#v", blockedStream.responses)
	}
	if got := runtime.calls.Load(); got != 3 {
		t.Fatalf("backend effects=%d, want 3; finding must affect subsequent operations", got)
	}

	if _, err := handler.CloseConnection(context.Background(), &pb.ConnectionClose{ConnectionId: "conn-delete"}); err != nil {
		t.Fatal(err)
	}
	analyzer.Stop()
	history := portraitStore.GetHistory("user-delete", 10)
	if len(history) != 1 || len(history[0].FlagsTriggered) == 0 || history[0].FlagsTriggered[0] != "HARD_BULK_DELETE" {
		t.Fatalf("blocked decision was not persisted into portrait history: %#v", history)
	}
	if baseline := engine.Baseline().GetBaseline("device-delete"); baseline != nil {
		t.Fatalf("alerted connection contaminated trusted baseline: %#v", baseline)
	}
}

func TestPortraitV2BlocksBlacklistedDeviceEvenForL0Read(t *testing.T) {
	store, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	portraitStore := portrait.NewStore(store)
	if err := portraitStore.BlacklistDevice("blocked-device", "operator quarantine"); err != nil {
		t.Fatal(err)
	}
	engine := decisionv2.NewDefaultEngine(portraitStore)
	outputBuffer := output.NewOutputBuffer()
	defer outputBuffer.Stop()
	router := router_v1.NewRouter(router_v1.NewOperationRiskTable(), outputBuffer, nil, 1, 8)
	defer router.Shutdown()
	dispatcher := dispatch.NewDispatchManager(dispatch.DispatcherConfig{
		Policy: dispatch.PoolPolicy{MinWorkers: 1, MaxWorkers: 1, MaxQueueSize: 8}, Store: store, DecisionFn: engine.Evaluate,
	}, outputBuffer, alert.NewAlertQueue())
	defer dispatcher.Shutdown()
	runtime := &countingOperationRuntime{}
	handler := NewHandler(nil, engine, router, nil, outputBuffer, nil, portraitStore, nil, dispatcher, nil, nil, runtime, "", nil)
	handler.connections["conn-blocked"] = &types.ConnectionContext{
		ConnectionID: "conn-blocked", DeviceUUID: "blocked-device", UserID: "user",
		Protocol: "http", TargetAddr: "backend.invalid:80", ConnectedAt: time.Now(),
	}
	stream := &singleProxyStream{ctx: context.Background(), request: &pb.ProxyRequest{
		ConnectionId: "conn-blocked", DeviceUuid: "blocked-device", UserId: "user", Timestamp: time.Now().UnixMilli(),
		RawHttpRequest: []byte("GET /api/cloud/public/images HTTP/1.1\r\nHost: backend.invalid\r\n\r\n"),
	}}
	if err := handler.ProxyStream(stream); err != io.EOF {
		t.Fatalf("ProxyStream error=%v, want EOF", err)
	}
	if len(stream.responses) != 1 || stream.responses[0].GetStatus() != pb.Status_BLOCKED {
		t.Fatalf("blacklisted L0 request was not blocked: %#v", stream.responses)
	}
	if runtime.calls.Load() != 0 {
		t.Fatalf("blacklisted L0 request reached Runtime %d time(s)", runtime.calls.Load())
	}
}
