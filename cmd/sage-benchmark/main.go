// sage-benchmark 运行 SAGE–Threshold 在线开销与多域扩展实验。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"Threshold/server/security"
	"Threshold/server/security/authz"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type config struct {
	SchemaVersion     string   `json:"schema_version"`
	Seed              int64    `json:"seed"`
	WarmupRequests    int      `json:"warmup_requests"`
	RequestsPerRepeat int      `json:"requests_per_repeat"`
	Repeats           int      `json:"repeats"`
	Concurrency       []int    `json:"concurrency"`
	DomainCounts      []int    `json:"domain_counts"`
	Modes             []string `json:"modes"`
	Profiles          []string `json:"profiles"`
}

type measurement struct {
	Mode           string  `json:"mode"`
	Profile        string  `json:"profile"`
	DomainCount    int     `json:"domain_count"`
	Concurrency    int     `json:"concurrency"`
	Repeat         int     `json:"repeat"`
	Requests       int     `json:"requests"`
	Succeeded      int64   `json:"succeeded"`
	Denied         int64   `json:"denied"`
	StateConflicts int64   `json:"state_conflicts"`
	Errors         int64   `json:"errors"`
	DurationMS     float64 `json:"duration_ms"`
	ThroughputRPS  float64 `json:"throughput_rps"`
	GoodputRPS     float64 `json:"goodput_rps"`
	P50MS          float64 `json:"p50_ms"`
	P95MS          float64 `json:"p95_ms"`
	P99MS          float64 `json:"p99_ms"`
}

type report struct {
	SchemaVersion string        `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Host          hostInfo      `json:"host"`
	Config        config        `json:"config"`
	Manifest      string        `json:"manifest"`
	Measurements  []measurement `json:"measurements"`
	Limitations   []string      `json:"limitations"`
}

type hostInfo struct {
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	GoVersion string `json:"go_version"`
	CPUs      int    `json:"logical_cpus"`
}

type backend struct {
	address  string
	server   *http.Server
	listener net.Listener
}

func startBackend() (*backend, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &backend{address: listener.Addr().String(), listener: listener}
	b.server = &http.Server{Handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		_ = request.Body.Close()
		response.Header().Set("Content-Type", "text/plain")
		_, _ = response.Write([]byte("ok"))
	})}
	go func() {
		_ = b.server.Serve(listener)
	}()
	return b, nil
}
func (b *backend) close() { _ = b.server.Close() }

type localEnforcer struct{}

func (localEnforcer) Decide(_ context.Context, match sagedomain.Match) (sagedomain.DecisionResult, error) {
	return sagedomain.DecisionResult{Allowed: true, Reason: "local benchmark allow", Token: &sagedomain.DecisionToken{DomainID: match.DomainID, DecisionID: "local-" + match.DomainID}}, nil
}
func (localEnforcer) Commit(context.Context, sagedomain.DecisionToken) error { return nil }
func (localEnforcer) Abort(context.Context, sagedomain.DecisionToken) error  { return nil }
func (localEnforcer) Close() error                                           { return nil }

func rawRequest(target string, domainIndex int) *security.ForwardRequest {
	body := `{"target":"internal"}`
	path := fmt.Sprintf("/v1/bench/d%d/record", domainIndex)
	raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: bench.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
	return &security.ForwardRequest{Target: target, RawPayload: []byte(raw)}
}

func directRequest(client *http.Client, target string, domainIndex int) error {
	body := `{"target":"internal"}`
	request, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/v1/bench/d%d/record", target, domainIndex), strings.NewReader(body))
	if err != nil {
		return err
	}
	request.Host = "bench.example"
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return err
}

func buildRuntime(mode, endpoint, manifest, backendAddress string, domains int) (security.Runtime, error) {
	apps := []upstream.AppConfig{{ID: "bench", Domains: []string{"bench.example"}, Paths: []string{"/v1/bench/*"}, Backends: []string{backendAddress}}}
	base := security.RuntimeConfig{Upstream: &upstream.UpstreamConfig{Apps: apps}, Authz: &authz.AuthzConfig{DefaultPolicy: "deny"}}
	if mode == "sr" {
		return security.NewRuntime(base)
	}
	if mode != "resolver" && mode != "sage_grpc" {
		return nil, fmt.Errorf("unsupported runtime mode %q", mode)
	}
	domainSpecs := make([]sagedomain.DomainSpec, 0, domains)
	for index := 0; index < domains; index++ {
		domainID := fmt.Sprintf("benchmark-domain-%d", index)
		version := "benchmark-v1"
		selectedManifest := manifest
		if mode == "sage_grpc" {
			selectedManifest = benchmarkManifestPath(manifest, domainID, version)
		}
		domainSpecs = append(domainSpecs, sagedomain.DomainSpec{ID: domainID, Enabled: true, Sidecar: "sage", Manifest: selectedManifest, DomainVersion: version,
			Scope:       sagedomain.ScopeSpec{AppID: "bench", PathPrefix: fmt.Sprintf("/v1/bench/d%d", index)},
			Invocations: []sagedomain.InvocationSpec{{Method: "POST", Path: fmt.Sprintf("/v1/bench/d%d/record", index), Agent: "worker", Tool: "record_internal", Params: map[string]string{"target": "body.target"}}},
		})
	}
	base.Sidecars = &sidecar.Config{Enabled: true, FailClosed: true, Sidecars: []sidecar.Spec{{Name: "sage", Type: "grpc", Endpoint: endpoint, Stage: sidecar.StageTransactional, Enabled: true, TimeoutMS: 2000}}}
	base.SAGEDomains = &sagedomain.Config{Enabled: true, Domains: domainSpecs}
	if mode == "resolver" {
		base.SAGEEnforcer = localEnforcer{}
	}
	return security.NewRuntime(base)
}

// benchmarkManifestPath makes each SAGE domain identity distinct while keeping
// the exact same safe tool semantics. Generated files are part of raw evidence.
func benchmarkManifestPath(template, domainID, version string) string {
	content, err := os.ReadFile(template)
	if err != nil {
		panic(err)
	}
	text := strings.Replace(string(content), "domain_id: benchmark-domain", "domain_id: "+domainID, 1)
	text = strings.Replace(text, "domain_version: \"benchmark-v1\"", "domain_version: \""+version+"\"", 1)
	directory := filepath.Join("experiments", "sage_threshold", "raw", "generated_manifests")
	if err := os.MkdirAll(directory, 0755); err != nil {
		panic(err)
	}
	path := filepath.Join(directory, domainID+".yaml")
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		panic(err)
	}
	return path
}

// runner owns the resources for one configuration.  It deliberately survives
// warm-up and all repeats, so a measurement does not benchmark transient socket
// churn from repeatedly constructing a backend, connection pool, or gRPC client.
type runner struct {
	mode      string
	backend   *backend
	direct    *http.Transport
	directCli *http.Client
	runtime   security.Runtime
}

func newRunner(mode, endpoint, manifest string, domains, concurrency int, backend *backend) (*runner, error) {
	transport := &http.Transport{MaxIdleConns: concurrency, MaxIdleConnsPerHost: concurrency, IdleConnTimeout: 2 * time.Second}
	r := &runner{mode: mode, backend: backend, direct: transport, directCli: &http.Client{Transport: transport, Timeout: 2 * time.Second}}
	if mode == "backend" {
		return r, nil
	}
	instance, err := buildRuntime(mode, endpoint, manifest, backend.address, domains)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	r.runtime = instance
	return r, nil
}

func (r *runner) close() {
	if r.runtime != nil {
		_ = r.runtime.(interface{ Close() error }).Close()
	}
	r.direct.CloseIdleConnections()
}

func (r *runner) oneMeasurement(profile string, domains, concurrency, requests, repeat int) measurement {
	latencies := make([]float64, requests)
	var next, succeeded, denied, stateConflicts, failures int64
	started := time.Now()
	var group sync.WaitGroup
	for worker := 0; worker < concurrency; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for {
				index := int(atomic.AddInt64(&next, 1) - 1)
				if index >= requests {
					return
				}
				domainIndex := 0
				if profile == "sharded" {
					domainIndex = index % domains
				}
				callStart := time.Now()
				var callError error
				if r.mode == "backend" {
					callError = directRequest(r.directCli, r.backend.address, domainIndex)
				} else {
					response := r.runtime.Process(rawRequest(r.backend.address, domainIndex))
					if response == nil {
						callError = fmt.Errorf("nil response")
					} else {
						callError = response.Err
					}
				}
				latencies[index] = float64(time.Since(callStart).Microseconds()) / 1000
				if callError == nil {
					atomic.AddInt64(&succeeded, 1)
					// The Python runtime maps PENDING_DECISION to gRPC ABORTED. The
					// transport error therefore carries a stable gRPC code rather than
					// necessarily exposing the internal enum name.
				} else if status.Code(callError) == codes.Aborted || strings.Contains(callError.Error(), "PENDING_DECISION") {
					atomic.AddInt64(&stateConflicts, 1)
				} else if strings.Contains(callError.Error(), "SAGE deny") {
					atomic.AddInt64(&denied, 1)
				} else {
					atomic.AddInt64(&failures, 1)
				}
			}
		}()
	}
	group.Wait()
	duration := time.Since(started)
	sort.Float64s(latencies)
	return measurement{Mode: r.mode, Profile: profile, DomainCount: domains, Concurrency: concurrency, Repeat: repeat, Requests: requests,
		Succeeded: succeeded, Denied: denied, StateConflicts: stateConflicts, Errors: failures, DurationMS: float64(duration.Microseconds()) / 1000,
		ThroughputRPS: float64(requests) / duration.Seconds(), GoodputRPS: float64(succeeded) / duration.Seconds(), P50MS: percentile(latencies, .50), P95MS: percentile(latencies, .95), P99MS: percentile(latencies, .99)}
}

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	index := int(math.Ceil(p*float64(len(values)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(values) {
		index = len(values) - 1
	}
	return values[index]
}

func main() {
	var configPath, endpoint, manifest, output string
	flag.StringVar(&configPath, "config", filepath.Join("experiments", "sage_threshold", "configs", "first_run.json"), "实验矩阵配置")
	flag.StringVar(&endpoint, "sage-endpoint", "127.0.0.1:50061", "SAGE Runtime 地址")
	flag.StringVar(&manifest, "manifest", filepath.Join("experiments", "sage_threshold", "manifests", "benchmark_domain.yaml"), "基准 manifest")
	flag.StringVar(&output, "output", "", "输出 JSON 路径，默认按时间写入 raw")
	flag.Parse()
	data, err := os.ReadFile(configPath)
	if err != nil {
		fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		fatal(err)
	}
	if output == "" {
		output = filepath.Join("experiments", "sage_threshold", "raw", "benchmark_"+time.Now().Format("20060102_150405")+".json")
	}
	measurements := make([]measurement, 0)
	for _, mode := range cfg.Modes {
		for _, profile := range cfg.Profiles {
			for _, domains := range cfg.DomainCounts {
				if mode == "backend" && (domains != 1 || profile != "hotspot") {
					continue
				}
				for _, concurrency := range cfg.Concurrency {
					backend, createBackendErr := startBackend()
					if createBackendErr != nil {
						fatal(fmt.Errorf("backend %s/%s/d%d/c%d: %w", mode, profile, domains, concurrency, createBackendErr))
					}
					runner, createRunnerErr := newRunner(mode, endpoint, manifest, domains, concurrency, backend)
					if createRunnerErr != nil {
						backend.close()
						fatal(fmt.Errorf("runtime %s/%s/d%d/c%d: %w", mode, profile, domains, concurrency, createRunnerErr))
					}
					for repeat := 1; repeat <= cfg.Repeats; repeat++ {
						measurement := runner.oneMeasurement(profile, domains, concurrency, cfg.WarmupRequests, 0)
						_ = measurement
						measurement = runner.oneMeasurement(profile, domains, concurrency, cfg.RequestsPerRepeat, repeat)
						measurements = append(measurements, measurement)
						fmt.Printf("%s %s domains=%d concurrency=%d repeat=%d: offered=%.1f rps goodput=%.1f, ok=%d deny=%d conflict=%d err=%d\n", mode, profile, domains, concurrency, repeat, measurement.ThroughputRPS, measurement.GoodputRPS, measurement.Succeeded, measurement.Denied, measurement.StateConflicts, measurement.Errors)
					}
					runner.close()
					backend.close()
				}
			}
		}
	}
	result := report{SchemaVersion: "sage-threshold-benchmark-v1", GeneratedAt: time.Now().Format(time.RFC3339Nano),
		Host: hostInfo{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(), CPUs: runtime.NumCPU()}, Config: cfg, Manifest: manifest, Measurements: measurements,
		Limitations: []string{
			"A pending transition serializes one SAGE domain; the hotspot profile reports this as a state conflict.",
			"Single-host results support relative-overhead and trend analysis, not production capacity claims.",
			"Undeclared tool reads/writes and external side effects are outside the modeled guarantee boundary.",
		}}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(output, append(encoded, '\n'), 0644); err != nil {
		fatal(err)
	}
	fmt.Printf("完成：%d 个测量，原始结果：%s\n", len(measurements), output)
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
