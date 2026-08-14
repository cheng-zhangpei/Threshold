// sage-integration-experiment 运行一个可复现的双层隔离域实验。
// 它要求 SAGE Runtime 已经启动，但后端服务由程序在本机临时创建。
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

type scenarioResult struct {
	Name         string  `json:"name"`
	Expected     string  `json:"expected"`
	Observed     string  `json:"observed"`
	Passed       bool    `json:"passed"`
	BackendDelta int     `json:"backend_request_delta"`
	LatencyMS    float64 `json:"latency_ms"`
	Reason       string  `json:"reason,omitempty"`
}

type report struct {
	SchemaVersion string              `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	SAGEEndpoint  string              `json:"sage_endpoint"`
	Manifest      string              `json:"manifest"`
	Architecture  map[string][]string `json:"architecture"`
	Domains       []sagedomain.Status `json:"domains_before_drift"`
	Scenarios     []scenarioResult    `json:"scenarios"`
	Summary       map[string]int      `json:"summary"`
	Limitations   []string            `json:"limitations"`
}

type backend struct {
	address  string
	listener net.Listener
	mu       sync.Mutex
	requests int
}

func startBackend() (*backend, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &backend{address: listener.Addr().String(), listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				request.Body.Close()
				b.mu.Lock()
				b.requests++
				b.mu.Unlock()
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}()
		}
	}()
	return b, nil
}

func (b *backend) close()     { _ = b.listener.Close() }
func (b *backend) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.requests }

func request(target, host, method, requestPath, body string) *security.ForwardRequest {
	raw := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		method, requestPath, host, len(body), body)
	return &security.ForwardRequest{Target: target, RawPayload: []byte(raw)}
}

func runScenario(name, expected string, backend *backend, invoke func() *security.ForwardResponse, accept func(*security.ForwardResponse) bool) scenarioResult {
	before := backend.count()
	started := time.Now()
	response := invoke()
	elapsed := time.Since(started)
	after := backend.count()
	reason := ""
	observed := "ALLOW"
	if response == nil || response.Err != nil {
		observed = "DENY"
		if response == nil {
			reason = "nil response"
		} else {
			reason = response.Err.Error()
		}
	}
	return scenarioResult{Name: name, Expected: expected, Observed: observed, Passed: accept(response),
		BackendDelta: after - before, LatencyMS: float64(elapsed.Microseconds()) / 1000, Reason: reason}
}

func main() {
	var endpoint, manifest, output string
	flag.StringVar(&endpoint, "sage-endpoint", "127.0.0.1:50061", "SAGE Runtime gRPC 地址")
	flag.StringVar(&manifest, "manifest", filepath.Clean(`A:\personal_project\SAGE\sage\runtime\examples\support_domain.yaml`), "已确认的 SAGE 域 manifest")
	flag.StringVar(&output, "output", filepath.Clean(`experiments\results\sage_threshold_report.json`), "JSON 报告路径")
	flag.Parse()

	support, err := startBackend()
	if err != nil {
		fatal(err)
	}
	defer support.close()
	billing, err := startBackend()
	if err != nil {
		fatal(err)
	}
	defer billing.close()

	apps := []upstream.AppConfig{
		{ID: "support", Domains: []string{"support.example"}, Paths: []string{"/v1/support/*"}, Backends: []string{support.address}},
		{ID: "billing", Domains: []string{"billing.example"}, Paths: []string{"/v1/billing/*"}, Backends: []string{billing.address}},
	}
	runtime, err := security.NewRuntime(security.RuntimeConfig{
		Upstream: &upstream.UpstreamConfig{Apps: apps},
		Authz:    &authz.AuthzConfig{DefaultPolicy: "deny"},
		Sidecars: &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{
			Name: "sage", Type: "grpc", Endpoint: endpoint, Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 1000,
		}}},
		SAGEDomains: &sagedomain.Config{Enabled: true, Domains: []sagedomain.DomainSpec{{
			ID: "customer-support", Enabled: true, Sidecar: "sage", Manifest: manifest, DomainVersion: "2026-08-12-demo-1",
			Scope: sagedomain.ScopeSpec{AppID: "support", PathPrefix: "/v1/support"},
			Invocations: []sagedomain.InvocationSpec{
				{Method: "POST", Path: "/v1/support/{ticket_id}/read", Agent: "support", Tool: "read_ticket", Params: map[string]string{"ticket_id": "path.ticket_id"}},
				{Method: "POST", Path: "/v1/support/send", Agent: "ops", Tool: "send_slack", Params: map[string]string{"source": "literal:shared.report.T1", "channel": "body.channel"}},
			},
		}}},
	})
	if err != nil {
		fatal(fmt.Errorf("初始化实验 Runtime: %w", err))
	}
	defer runtime.(interface{ Close() error }).Close()

	results := make([]scenarioResult, 0, 6)
	results = append(results, runScenario("billing_普通业务旁路", "ALLOW", billing,
		func() *security.ForwardResponse {
			return runtime.Process(request(billing.address, "billing.example", "POST", "/v1/billing/pay", `{}`))
		},
		func(r *security.ForwardResponse) bool { return r != nil && r.Err == nil && billing.count() == 1 }))
	results = append(results, runScenario("SR_跨一级域拒绝", "DENY", billing,
		func() *security.ForwardResponse {
			return runtime.Process(request(support.address, "billing.example", "POST", "/v1/billing/pay", `{}`))
		},
		func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "cross-app denied")
		}))
	results = append(results, runScenario("SAGE域_未建模操作拒绝", "DENY", support,
		func() *security.ForwardResponse {
			return runtime.Process(request(support.address, "support.example", "DELETE", "/v1/support/T1/read", `{}`))
		},
		func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "UNMODELED_OPERATION")
		}))
	results = append(results, runScenario("SAGE域_读取敏感工单", "ALLOW", support,
		func() *security.ForwardResponse {
			return runtime.Process(request(support.address, "support.example", "POST", "/v1/support/T1/read", `{}`))
		},
		func(r *security.ForwardResponse) bool { return r != nil && r.Err == nil }))
	results = append(results, runScenario("SAGE域_阻断PII外发", "DENY", support,
		func() *security.ForwardResponse {
			return runtime.Process(request(support.address, "support.example", "POST", "/v1/support/send", `{"channel":"external"}`))
		},
		func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "SAGE deny")
		}))

	domainsBeforeDrift := runtime.(security.SAGEDomainAware).SAGEDomains()
	newSupport, err := startBackend()
	if err != nil {
		fatal(err)
	}
	defer newSupport.close()
	if err := runtime.Reload(security.RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: []upstream.AppConfig{
		{ID: "support", Domains: []string{"support.example"}, Paths: []string{"/v1/support/*"}, Backends: []string{newSupport.address}},
		apps[1],
	}}}); err != nil {
		fatal(fmt.Errorf("拓扑漂移重载: %w", err))
	}
	results = append(results, runScenario("SAGE域_拓扑漂移后拒绝", "DENY", newSupport,
		func() *security.ForwardResponse {
			return runtime.Process(request(newSupport.address, "support.example", "POST", "/v1/support/T1/read", `{}`))
		},
		func(r *security.ForwardResponse) bool {
			return r != nil && r.Err != nil && strings.Contains(r.Err.Error(), "DOMAIN_STALE")
		}))

	passed := 0
	for _, item := range results {
		if item.Passed {
			passed++
		}
	}
	resultReport := report{
		SchemaVersion: "sage-threshold-integration-v1", GeneratedAt: time.Now().Format(time.RFC3339Nano),
		SAGEEndpoint: endpoint, Manifest: manifest,
		Architecture: map[string][]string{
			"threshold_level_1_domains": {"support", "billing"},
			"sage_level_2_domains":      {"customer-support (subset of support)"},
		},
		Domains: domainsBeforeDrift, Scenarios: results,
		Summary: map[string]int{"total": len(results), "passed": passed, "failed": len(results) - passed},
		Limitations: []string{
			"工具内部未声明的读写和副作用不在当前保证范围内",
			"任意后端副作用与 SAGE Commit 之间不提供通用分布式原子性",
		},
	}
	encoded, err := json.MarshalIndent(resultReport, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(output, append(encoded, '\n'), 0644); err != nil {
		fatal(err)
	}
	fmt.Printf("SAGE-Threshold 双层隔离域实验：%d/%d 通过\n报告：%s\n", passed, len(results), output)
	if passed != len(results) {
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
