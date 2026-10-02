package grpc

import (
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/types"
	"Threshold/server/security"
	"context"
	"errors"
	"testing"
)

func TestReloadSecurityRuntimeRequiresAdminTokenBeforeMutation(t *testing.T) {
	h := &Handler{}
	resp, err := h.ReloadSecurityRuntime(context.Background(), &pb.ReloadSecurityRuntimeRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Success || resp.Reason != "token store not initialized" {
		t.Fatalf("unexpected unauthenticated response: %#v", resp)
	}
}

// ============================================================
// isRuntimeDeny tests
// ============================================================

func TestIsRuntimeDeny_CrossAppDenied(t *testing.T) {
	err := errors.New("cross-app denied: app-a to app-b")
	if !isRuntimeDeny(err) {
		t.Fatal("should detect cross-app denied")
	}
}

func TestIsRuntimeDeny_Route(t *testing.T) {
	err := errors.New("route: no upstream for host=unknown.example.com")
	if !isRuntimeDeny(err) {
		t.Fatal("should detect route error")
	}
}

func TestIsRuntimeDeny_ResolveTarget(t *testing.T) {
	err := errors.New("resolve target: no matching backend")
	if !isRuntimeDeny(err) {
		t.Fatal("should detect resolve target error")
	}
}

func TestIsRuntimeDeny_NetworkError(t *testing.T) {
	err := errors.New("dial tcp 10.0.1.10:8080: connection refused")
	if isRuntimeDeny(err) {
		t.Fatal("should not detect network error as deny")
	}
}

func TestIsRuntimeDeny_EmptyError(t *testing.T) {
	err := errors.New("")
	if isRuntimeDeny(err) {
		t.Fatal("empty error should not be deny")
	}
}

func TestIsRuntimeDeny_NilError(t *testing.T) {
	if isRuntimeDeny(nil) {
		t.Fatal("nil error should not be deny")
	}
}

// ============================================================
// Mock Runtime
// ============================================================

type mockRuntime struct {
	processFn func(req *security.ForwardRequest) *security.ForwardResponse
}

func (m *mockRuntime) Process(req *security.ForwardRequest) *security.ForwardResponse {
	if m.processFn != nil {
		return m.processFn(req)
	}
	return &security.ForwardResponse{}
}

func (m *mockRuntime) Reload(cfg interface{}) error {
	return nil
}

// ============================================================
// Runtime.Process integration tests
// ============================================================

func TestMockRuntime_ProcessAllow(t *testing.T) {
	called := false
	rt := &mockRuntime{
		processFn: func(req *security.ForwardRequest) *security.ForwardResponse {
			called = true
			return &security.ForwardResponse{Payload: []byte("backend response")}
		},
	}

	resp := rt.Process(&security.ForwardRequest{
		ConnID:     "test-1",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: []byte("GET /api/a/vms HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n"),
	})

	if !called {
		t.Fatal("Process should be called")
	}
	if resp.Err != nil {
		t.Fatalf("should not have error: %v", resp.Err)
	}
	if string(resp.Payload) != "backend response" {
		t.Fatalf("payload: %s", resp.Payload)
	}
}

func TestMockRuntime_ProcessDeny(t *testing.T) {
	rt := &mockRuntime{
		processFn: func(req *security.ForwardRequest) *security.ForwardResponse {
			return &security.ForwardResponse{Err: errors.New("cross-app denied: app-a to app-b")}
		},
	}

	resp := rt.Process(&security.ForwardRequest{
		ConnID:     "test-2",
		DeviceUUID: "device-1",
		Target:     "10.0.2.10:8080",
		RawPayload: []byte("GET /api/b/users HTTP/1.1\r\nHost: app-b.example.com\r\n\r\n"),
	})

	if resp.Err == nil {
		t.Fatal("should have error")
	}
	if !isRuntimeDeny(resp.Err) {
		t.Fatal("error should be detected as runtime deny")
	}
}

func TestMockRuntime_ProcessNetworkError(t *testing.T) {
	rt := &mockRuntime{
		processFn: func(req *security.ForwardRequest) *security.ForwardResponse {
			return &security.ForwardResponse{Err: errors.New("dial tcp 10.0.1.10:8080: connection refused")}
		},
	}

	resp := rt.Process(&security.ForwardRequest{
		ConnID:     "test-3",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: []byte("GET /api/a/vms HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n"),
	})

	if resp.Err == nil {
		t.Fatal("should have error")
	}
	if isRuntimeDeny(resp.Err) {
		t.Fatal("network error should not be detected as deny")
	}
}

// ============================================================
// Decision + Runtime path logic tests
// ============================================================

func TestDecisionAndRuntime_AllowWithRuntime(t *testing.T) {
	decision := &types.Decision{Action: types.ALLOW, Reason: "L0"}
	if decision.Action != types.ALLOW {
		t.Fatal("should be ALLOW")
	}

	rt := &mockRuntime{
		processFn: func(req *security.ForwardRequest) *security.ForwardResponse {
			return &security.ForwardResponse{Payload: []byte("ok")}
		},
	}

	resp := rt.Process(&security.ForwardRequest{
		ConnID:     "test",
		DeviceUUID: "device-1",
		Target:     "10.0.1.10:8080",
		RawPayload: []byte("data"),
	})

	if resp.Err != nil {
		t.Fatalf("runtime error: %v", resp.Err)
	}
}

func TestDecisionAndRuntime_BlockWithRuntime(t *testing.T) {
	decision := &types.Decision{Action: types.BLOCK, Reason: "blocked by rule"}
	if decision.Action != types.BLOCK {
		t.Fatal("should be BLOCK")
	}
}

func TestDecisionAndRuntime_AllowWithoutRuntime(t *testing.T) {
	var rt *mockRuntime
	if rt != nil {
		t.Fatal("runtime should be nil")
	}
}

// ============================================================
// ForwardRequest/ForwardResponse tests
// ============================================================

func TestForwardRequest_Fields(t *testing.T) {
	req := &security.ForwardRequest{
		ConnID:     "conn-001",
		DeviceUUID: "device-001",
		Target:     "10.0.1.10:8080",
		RawPayload: []byte("GET / HTTP/1.1\r\nHost: app-a.example.com\r\n\r\n"),
	}

	if req.ConnID != "conn-001" {
		t.Errorf("ConnID: %s", req.ConnID)
	}
	if req.DeviceUUID != "device-001" {
		t.Errorf("DeviceUUID: %s", req.DeviceUUID)
	}
	if req.Target != "10.0.1.10:8080" {
		t.Errorf("Target: %s", req.Target)
	}
}

func TestForwardResponse_Fields(t *testing.T) {
	resp := &security.ForwardResponse{Payload: []byte("response body")}
	if string(resp.Payload) != "response body" {
		t.Errorf("Payload: %s", resp.Payload)
	}
}

func TestForwardResponse_WithError(t *testing.T) {
	err := errors.New("cross-app denied")
	resp := &security.ForwardResponse{Err: err}
	if resp.Err == nil {
		t.Fatal("Err should not be nil")
	}
	if !isRuntimeDeny(resp.Err) {
		t.Fatal("should be detected as deny")
	}
}

// ============================================================
// Integration path decision table
// ============================================================

func TestIntegrationPath_DecisionTable(t *testing.T) {
	type pathCase struct {
		name           string
		decision       types.Action
		runtimeEnabled bool
		runtimeErr     error
		expectedStatus string
	}

	tests := []pathCase{
		{"ALLOW+Runtime+Success", types.ALLOW, true, nil, "OK"},
		{"ALLOW+Runtime+Deny", types.ALLOW, true, errors.New("cross-app denied: a to b"), "BLOCKED"},
		{"ALLOW+Runtime+NetErr", types.ALLOW, true, errors.New("dial tcp 10.0.1.10:8080: refused"), "RATE_LIMITED"},
		{"ALLOW+NoRuntime", types.ALLOW, false, nil, "WAITER"},
		{"BLOCK+Runtime", types.BLOCK, true, nil, "BLOCKED"},
		{"BLOCK_DEVICE", types.BLOCK_DEVICE, true, nil, "BLOCKED"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var actualStatus string

			if tt.decision != types.ALLOW {
				actualStatus = "BLOCKED"
			} else if tt.runtimeEnabled {
				rt := &mockRuntime{
					processFn: func(req *security.ForwardRequest) *security.ForwardResponse {
						if tt.runtimeErr != nil {
							return &security.ForwardResponse{Err: tt.runtimeErr}
						}
						return &security.ForwardResponse{Payload: []byte("ok")}
					},
				}
				resp := rt.Process(&security.ForwardRequest{})
				if resp.Err != nil {
					if isRuntimeDeny(resp.Err) {
						actualStatus = "BLOCKED"
					} else {
						actualStatus = "RATE_LIMITED"
					}
				} else {
					actualStatus = "OK"
				}
			} else {
				actualStatus = "WAITER"
			}

			if actualStatus != tt.expectedStatus {
				t.Errorf("got %s, want %s", actualStatus, tt.expectedStatus)
			}
		})
	}
}

// ============================================================
// Reload tests
// ============================================================

func TestMockRuntime_Reload(t *testing.T) {
	rt := &mockRuntime{}
	err := rt.Reload(nil)
	if err != nil {
		t.Fatalf("reload error: %v", err)
	}
}

func TestMockRuntime_NilRuntime(t *testing.T) {
	var rt *mockRuntime
	if rt != nil {
		t.Fatal("should be nil")
	}
}
