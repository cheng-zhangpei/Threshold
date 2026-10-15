package security

import (
	"Threshold/server/security/semantic"
	"strings"
)

// OperationStatus is transport-neutral. gRPC and the framed TCP listener map
// it to their own wire status without reimplementing Runtime error semantics.
type OperationStatus uint8

const (
	OperationOK OperationStatus = iota
	OperationDenied
	OperationFailed
)

// OperationResult is the only result exposed by the shared request/response
// business path. Payload is populated only after the selected Adapter has
// completed its backend effect and response filtering.
type OperationResult struct {
	Status         OperationStatus
	Payload        []byte
	Err            error
	SemanticEvents []semantic.Event
}

// OperationExecutor owns the common post-admission path used by Mode2 gRPC
// ProxyStream and Mode3 legacy framed requests. Transport code remains
// responsible for framing and status encoding; protocol detection, Adapter
// selection, routing, filtering, plugin decisions and backend I/O remain in
// the shared Runtime.
type OperationExecutor struct {
	runtime Runtime
}

func NewOperationExecutor(runtime Runtime) *OperationExecutor {
	return &OperationExecutor{runtime: runtime}
}

func (e *OperationExecutor) Execute(req *ForwardRequest) OperationResult {
	if e == nil || e.runtime == nil {
		return OperationResult{Status: OperationFailed, Err: errRuntimeUnavailable{}}
	}
	response := e.runtime.Process(req)
	if response == nil {
		return OperationResult{Status: OperationFailed, Err: errNilRuntimeResponse{}}
	}
	if response.Err != nil {
		status := OperationFailed
		if IsPolicyDeny(response.Err) {
			status = OperationDenied
		}
		return OperationResult{Status: status, Err: response.Err}
	}
	return OperationResult{Status: OperationOK, Payload: response.Payload, SemanticEvents: response.SemanticEvents}
}

// IsPolicyDeny centralizes the compatibility classification for existing
// Adapter errors. A later typed error migration now has one replacement point
// instead of separate string matching in each transport.
func IsPolicyDeny(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "cross-app denied") ||
		strings.Contains(message, "route:") ||
		strings.Contains(message, "resolve target:") ||
		strings.Contains(message, "runtime plugin") ||
		strings.Contains(message, "semantic parser") || strings.Contains(message, "semantic framework")
}

type errRuntimeUnavailable struct{}

func (errRuntimeUnavailable) Error() string { return "security runtime is unavailable" }

type errNilRuntimeResponse struct{}

func (errNilRuntimeResponse) Error() string { return "security runtime returned a nil response" }
