package security

import (
	"errors"
	"testing"

	"Threshold/server/security/upstream"
)

type executorRuntime struct {
	response *ForwardResponse
	calls    int
}

func TestRuntimeAdaptersShareOneSender(t *testing.T) {
	runtime, err := NewRuntime(RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{{
		ID: "app-a", Domains: []string{"a.example"}, Backends: []string{"127.0.0.1:8080"},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(*defaultRuntime).Close()
	implementation := runtime.(*defaultRuntime)
	agentAdapter := implementation.adapters[0].(*AgentAdapter)
	httpAdapter := implementation.adapters[1].(*HTTPAdapter)
	if agentAdapter.http != httpAdapter {
		t.Fatal("AgentAdapter does not share HTTP security chain")
	}
	genericAdapter := implementation.fallback.(*GenericAdapter)
	if implementation.sender == nil || httpAdapter.sender != implementation.sender || genericAdapter.sender != implementation.sender {
		t.Fatal("Runtime Adapters do not share the Runtime-owned Sender")
	}
	// 共享发送器还不够：插件裁决与发送前后的提交边界也必须由同一执行器负责。
	if httpAdapter.executor == nil || httpAdapter.executor != genericAdapter.executor || httpAdapter.executor.plugins != implementation.runtimePlugins {
		t.Fatal("Runtime Adapters do not share the generation-owned EffectExecutor")
	}
}

func TestRuntimeNilRequestRejectedBeforePolicyGate(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	r := rt.(*defaultRuntime)
	defer r.Close()
	r.SetPolicyGate(func(string) error {
		t.Fatal("nil request must not reach the policy gate")
		return nil
	})
	if result := r.Process(nil); result.Err == nil {
		t.Fatal("nil request must fail without panicking")
	}
}

func (r *executorRuntime) Process(*ForwardRequest) *ForwardResponse {
	r.calls++
	return r.response
}

func (r *executorRuntime) Reload(RuntimeConfig) error { return nil }

func TestOperationExecutorExecutesRuntimeExactlyOnce(t *testing.T) {
	runtime := &executorRuntime{response: &ForwardResponse{Payload: []byte("ok")}}
	result := NewOperationExecutor(runtime).Execute(&ForwardRequest{Target: "backend"})
	if result.Status != OperationOK || string(result.Payload) != "ok" || runtime.calls != 1 {
		t.Fatalf("result=%#v calls=%d", result, runtime.calls)
	}
}

func TestOperationExecutorClassifiesPolicyAndBackendFailures(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status OperationStatus
	}{
		{name: "route deny", err: errors.New("route: unknown application"), status: OperationDenied},
		{name: "plugin deny", err: errors.New("runtime plugin sage deny: policy"), status: OperationDenied},
		{name: "backend failure", err: errors.New("dial tcp: connection refused"), status: OperationFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewOperationExecutor(&executorRuntime{response: &ForwardResponse{Err: tt.err}}).Execute(&ForwardRequest{})
			if result.Status != tt.status || !errors.Is(result.Err, tt.err) {
				t.Fatalf("result=%#v", result)
			}
		})
	}
}
