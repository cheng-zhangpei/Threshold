package semanticpipeline

import (
	"Threshold/pkg/proto/pb"
	"context"
	"encoding/json"
	"google.golang.org/grpc"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type testService struct {
	pb.UnimplementedAgentSemanticPluginServer
	mu      sync.Mutex
	calls   []string
	tamper  bool
	deny    bool
	delay   time.Duration
	entered chan struct{}
}

func (s *testService) GetInfo(context.Context, *pb.SemanticInfoRequest) (*pb.SemanticInfoReply, error) {
	return &pb.SemanticInfoReply{Name: "test", Version: "1", ApiVersion: APIVersion, Ready: true, Capabilities: []string{"analyze", "transform", "validate"}}, nil
}
func (s *testService) record(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, v)
}
func (s *testService) Analyze(ctx context.Context, r *pb.SemanticRequest) (*pb.SemanticAnalyzeReply, error) {
	s.record("analyze")
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &pb.SemanticAnalyzeReply{Findings: []*pb.SemanticFinding{{Code: "test"}}}, nil
}
func (s *testService) Transform(ctx context.Context, r *pb.SemanticRequest) (*pb.SemanticTransformReply, error) {
	s.record("transform")
	if len(r.Findings) != 2 {
		return nil, context.Canceled
	}
	d, _ := DecodeDocument(r.DocumentJson)
	d.Messages[0].Text += "!"
	if s.tamper {
		d.Messages[0].ID = "changed"
	}
	out, _ := json.Marshal(d)
	return &pb.SemanticTransformReply{DocumentJson: out}, nil
}
func (s *testService) Validate(ctx context.Context, r *pb.SemanticRequest) (*pb.SemanticValidateReply, error) {
	s.record("validate")
	return &pb.SemanticValidateReply{Valid: !s.deny}, nil
}
func startService(t *testing.T, s *testService) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer()
	pb.RegisterAgentSemanticPluginServer(g, s)
	go g.Serve(l)
	t.Cleanup(g.Stop)
	return l.Addr().String()
}
func testConfig(endpoint string) Config {
	return Config{Enabled: true, FailClosed: true, Plugins: []Spec{{Name: "test", Endpoint: endpoint, Transport: "insecure", TimeoutMS: 1000, MaxConcurrency: 1, ConfigJSON: json.RawMessage(`{"algorithm":"test"}`)}}, Profiles: []Profile{{Name: "p", Analyze: []string{"test", "test"}, Transform: []string{"test", "test"}, Validate: []string{"test", "test"}}}}
}

var doc = []byte(`{"messages":[{"id":"/messages/0/content","text":"hello"}]}`)

func TestOrderedPipeline(t *testing.T) {
	s := &testService{}
	cfg := testConfig(startService(t, s))
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg.Profiles[0].Transform[0] = "broken"
	cfg.Plugins[0].ConfigJSON[0] = 'x'
	out, err := m.Process(context.Background(), "p", Context{AppID: "trusted"}, doc)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := DecodeDocument(out)
	if d.Messages[0].Text != "hello!!" {
		t.Fatalf("bad result %s", out)
	}
	if strings.Join(s.calls, ",") != "analyze,analyze,transform,transform,validate,validate" {
		t.Fatal(s.calls)
	}
	m.Close()
	m.Close()
	if _, err = m.Process(context.Background(), "p", Context{}, doc); err == nil {
		t.Fatal("closed pipeline accepted")
	}
}
func TestTamperAndDenial(t *testing.T) {
	for _, tamper := range []bool{true, false} {
		s := &testService{tamper: tamper, deny: !tamper}
		m, err := NewManager(testConfig(startService(t, s)))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := m.Process(context.Background(), "p", Context{}, doc); err == nil || out != nil {
			t.Fatal("expected closed failure")
		}
		m.Close()
		if tamper && strings.Contains(strings.Join(s.calls, ","), "validate") {
			t.Fatal("tamper reached next stage")
		}
	}
}
func TestDeadlineAndConcurrency(t *testing.T) {
	s := &testService{delay: time.Second, entered: make(chan struct{}, 1)}
	cfg := testConfig(startService(t, s))
	cfg.Plugins[0].TimeoutMS = 80
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	done := make(chan error, 1)
	go func() { _, err := m.Process(context.Background(), "p", Context{}, doc); done <- err }()
	<-s.entered
	start := time.Now()
	if _, err := m.Process(context.Background(), "p", Context{}, doc); err == nil {
		t.Fatal("accepted concurrent work")
	}
	if time.Since(start) > 40*time.Millisecond {
		t.Fatal("concurrency rejection blocked")
	}
	if err := <-done; err == nil {
		t.Fatal("deadline did not fail")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) != 1 {
		t.Fatal("unexpected retry")
	}
}
func TestDocumentBoundary(t *testing.T) {
	for _, bad := range []string{`{"messages":null}`, `{"messages":[{"id":"x"}]}`, `{"messages":[{"id":"x","text":null}]}`, `{"messages":[],"role":"admin"}`, `{"messages":[],"messages":[]}`, `{"messages":[{"id":"x","text":"a","text":"b"}]}`, `{"messages":[]} {}`} {
		if _, err := DecodeDocument([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if err := ValidateTransformation(doc, []byte(`{"messages":[{"id":"other","text":"x"}]}`)); err == nil {
		t.Fatal("accepted identity mutation")
	}
}
func TestConfigBoundary(t *testing.T) {
	cfg := testConfig("example.com:443")
	if ValidateConfig(cfg) == nil {
		t.Fatal("insecure nonloopback accepted")
	}
	cfg.Plugins[0].Endpoint = "localhost:1234"
	if ValidateConfig(cfg) == nil {
		t.Fatal("insecure DNS accepted")
	}
	cfg.Plugins[0].Endpoint = "127.0.0.1:1234"
	cfg.Profiles[0].Analyze = []string{"unknown"}
	if ValidateConfig(cfg) == nil {
		t.Fatal("unknown plugin accepted")
	}
	cfg = testConfig("127.0.0.1:1")
	cfg.Plugins[0].TimeoutMS = 30
	if m, err := NewManager(cfg); err == nil {
		m.Close()
		t.Fatal("unavailable plugin activated")
	}
}
