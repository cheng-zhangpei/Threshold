package semanticpipeline

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"Threshold/pkg/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

type plugin struct {
	spec   Spec
	conn   *grpc.ClientConn
	client pb.AgentSemanticPluginClient
	slots  chan struct{}
}

// Manager 的配置激活后只读；Close 可重复调用，可与 Process 并发。
type Manager struct {
	cfg      Config
	plugins  map[string]*plugin
	profiles map[string]Profile
	closed   atomic.Bool
	once     sync.Once
}

func NewManager(cfg Config) (*Manager, error) {
	cfg = CloneConfig(cfg)
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, plugins: map[string]*plugin{}, profiles: map[string]Profile{}}
	if !cfg.Enabled {
		return m, nil
	}
	// 任一实例握手失败都回收此前创建的所有连接，禁止部分激活。
	success := false
	defer func() {
		if !success {
			_ = m.Close()
		}
	}()
	for _, s := range cfg.Plugins {
		if s.TimeoutMS == 0 {
			s.TimeoutMS = 3000
		}
		if s.MaxConcurrency == 0 {
			s.MaxConcurrency = 32
		}
		creds := credentials.TransportCredentials(insecure.NewCredentials())
		if s.Transport == "tls" {
			pem, err := os.ReadFile(s.TLS.CAFile)
			if err != nil {
				return nil, fmt.Errorf("semantic plugin %q: cannot read CA", s.Name)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("semantic plugin %q: invalid CA", s.Name)
			}
			tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: s.TLS.ServerName}
			if s.TLS.CertFile != "" {
				cert, err := tls.LoadX509KeyPair(s.TLS.CertFile, s.TLS.KeyFile)
				if err != nil {
					return nil, fmt.Errorf("semantic plugin %q: invalid client certificate", s.Name)
				}
				tc.Certificates = []tls.Certificate{cert}
			}
			creds = credentials.NewTLS(tc)
		}
		conn, err := grpc.NewClient("passthrough:///"+s.Endpoint, grpc.WithTransportCredentials(creds), grpc.WithDisableRetry(), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(8<<20), grpc.MaxCallSendMsgSize(8<<20)))
		if err != nil {
			return nil, fmt.Errorf("semantic plugin %q: create connection failed", s.Name)
		}
		p := &plugin{spec: s, conn: conn, client: pb.NewAgentSemanticPluginClient(conn), slots: make(chan struct{}, s.MaxConcurrency)}
		m.plugins[s.Name] = p
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.TimeoutMS)*time.Millisecond)
		info, err := p.client.GetInfo(ctx, &pb.SemanticInfoRequest{ConfigJson: s.ConfigJSON})
		cancel()
		if err != nil {
			return nil, fmt.Errorf("semantic plugin %q: handshake RPC failed", s.Name)
		}
		if info == nil || !info.Ready || info.ApiVersion != APIVersion || info.Version == "" || info.Name == "" {
			return nil, fmt.Errorf("semantic plugin %q: incompatible or unready handshake", s.Name)
		}
		capabilities := map[string]bool{}
		for _, c := range info.Capabilities {
			capabilities[c] = true
		}
		for _, profile := range cfg.Profiles {
			for stage, list := range map[string][]string{"analyze": profile.Analyze, "transform": profile.Transform, "validate": profile.Validate} {
				for _, name := range list {
					if name == s.Name && !capabilities[stage] {
						return nil, fmt.Errorf("semantic plugin %q: missing %s capability", s.Name, stage)
					}
				}
			}
		}
	}
	for _, p := range cfg.Profiles {
		m.profiles[p.Name] = p
	}
	success = true
	return m, nil
}

// DecodeDocument 严格拒绝未知字段、缺失字段、重复键和尾随数据，保持窄语义边界。
func DecodeDocument(data []byte) (Document, error) {
	var d Document
	if len(data) > 8<<20 || !utf8.Valid(data) {
		return d, errors.New("semantic document size or encoding invalid")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, errors.New("invalid semantic document")
	}
	if dec.Decode(new(any)) != io.EOF {
		return d, errors.New("invalid semantic document trailing data")
	}
	// 标准解码会接受重复键，故另行检查键；同时强制 messages/id/text 字段存在。
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || len(root) != 1 || root["messages"] == nil || d.Messages == nil {
		return d, errors.New("invalid semantic document fields")
	}
	var raw []map[string]json.RawMessage
	if json.Unmarshal(root["messages"], &raw) != nil {
		return d, errors.New("invalid semantic messages")
	}
	seen := map[string]bool{}
	if len(d.Messages) > 4096 {
		return d, errors.New("too many semantic messages")
	}
	for i, m := range d.Messages {
		if len(m.ID) > 4096 || len(m.Text) > 2<<20 {
			return d, errors.New("semantic message limit exceeded")
		}
		if len(raw[i]) != 2 || raw[i]["id"] == nil || raw[i]["text"] == nil || bytes.Equal(bytes.TrimSpace(raw[i]["text"]), []byte("null")) || m.ID == "" || seen[m.ID] {
			return d, errors.New("invalid semantic message fields")
		}
		seen[m.ID] = true
	}
	if err := uniqueKeys(json.NewDecoder(bytes.NewReader(data))); err != nil {
		return d, err
	}
	return d, nil
}
func uniqueKeys(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return errors.New("invalid semantic JSON")
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if delim == '{' {
		seen := map[string]bool{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return errors.New("invalid semantic JSON")
			}
			key, _ := k.(string)
			if seen[key] {
				return errors.New("duplicate semantic JSON field")
			}
			seen[key] = true
			if err := uniqueKeys(dec); err != nil {
				return err
			}
		}
	} else if delim == '[' {
		for dec.More() {
			if err := uniqueKeys(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}

// ValidateTransformation 必须在每个 Transform 后执行，不能只校验最终输出。
func ValidateTransformation(original, candidate []byte) error {
	a, err := DecodeDocument(original)
	if err != nil {
		return err
	}
	b, err := DecodeDocument(candidate)
	if err != nil {
		return err
	}
	if len(a.Messages) != len(b.Messages) {
		return errors.New("semantic transform changed message count")
	}
	for i := range a.Messages {
		if a.Messages[i].ID != b.Messages[i].ID {
			return errors.New("semantic transform changed immutable message identity")
		}
	}
	return nil
}

// Process 依次运行 Analyze→Transform→Validate，每次 RPC 获得之前累积的 findings
// 及上一轮文档；错误不重试、不透传远端错误文本，防止原文进入调用方日志。
func (m *Manager) Process(ctx context.Context, profile string, facts Context, document []byte) ([]byte, error) {
	if m == nil || m.closed.Load() {
		return nil, errors.New("semantic pipeline closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !m.cfg.Enabled {
		if profile != "" {
			return nil, errors.New("semantic pipeline disabled")
		}
		return append([]byte(nil), document...), nil
	}
	p, ok := m.profiles[profile]
	if !ok {
		return nil, errors.New("semantic profile not found")
	}
	timeout := p.TimeoutMS
	if timeout == 0 {
		timeout = 30000
	}
	ctx, cancelChain := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancelChain()
	if _, err := DecodeDocument(document); err != nil {
		return nil, err
	}
	current := append([]byte(nil), document...)
	var findings []*pb.SemanticFinding
	trusted := &pb.SemanticContext{RequestId: facts.RequestID, AppId: facts.AppID, DeviceId: facts.DeviceID, Path: facts.Path, Direction: facts.Direction, Protocol: facts.Protocol}
	for stage, list := range [][]string{p.Analyze, p.Transform, p.Validate} {
		for _, name := range list {
			plugin := m.plugins[name]
			select {
			case plugin.slots <- struct{}{}:
			default:
				return nil, fmt.Errorf("semantic plugin %q: concurrency limit reached", name)
			}
			callCtx, cancel := context.WithTimeout(ctx, time.Duration(plugin.spec.TimeoutMS)*time.Millisecond)
			req := &pb.SemanticRequest{Context: trusted, DocumentJson: current, ConfigJson: plugin.spec.ConfigJSON, Findings: findings}
			var callErr error
			switch stage {
			case 0:
				var reply *pb.SemanticAnalyzeReply
				reply, callErr = plugin.client.Analyze(callCtx, req)
				if callErr == nil {
					if reply == nil {
						callErr = errors.New("empty reply")
					} else {
						for _, f := range reply.Findings {
							if f != nil {
								f.Plugin = name
								findings = append(findings, f)
							}
						}
					}
				}
			case 1:
				var reply *pb.SemanticTransformReply
				reply, callErr = plugin.client.Transform(callCtx, req)
				if callErr == nil {
					if reply == nil {
						callErr = errors.New("empty reply")
					} else if callErr = ValidateTransformation(document, reply.DocumentJson); callErr == nil {
						current = append([]byte(nil), reply.DocumentJson...)
						for _, f := range reply.Findings {
							if f != nil {
								f.Plugin = name
								findings = append(findings, f)
							}
						}
					}
				}
			case 2:
				var reply *pb.SemanticValidateReply
				reply, callErr = plugin.client.Validate(callCtx, req)
				if callErr == nil {
					if reply == nil || !reply.Valid {
						callErr = errors.New("validation denied")
					} else {
						for _, f := range reply.Findings {
							if f != nil {
								f.Plugin = name
								findings = append(findings, f)
							}
						}
					}
				}
			}
			cancel()
			<-plugin.slots
			if callErr == nil {
				callErr = validateFindings(findings)
			}
			if callErr != nil {
				return nil, fmt.Errorf("semantic plugin %q: %s failed", name, []string{"analyze", "transform", "validate"}[stage])
			}
		}
	}
	return current, nil
}

// validateFindings 限制跨插件传递的元信息，防止不可信插件通过元信息耗尽资源。
// description 不写入日志；code/severity 仅接受有限安全字符。
func validateFindings(findings []*pb.SemanticFinding) error {
	if len(findings) > 256 {
		return errors.New("too many semantic findings")
	}
	safe := func(s string, max int) bool {
		if len(s) > max {
			return false
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == ':' || c == '/') {
				return false
			}
		}
		return true
	}
	for _, f := range findings {
		if !safe(f.Code, 64) || !safe(f.Severity, 32) || len(f.Description) > 1024 || len(f.MessageId) > 4096 || !utf8.ValidString(f.Description) || !utf8.ValidString(f.MessageId) {
			return errors.New("invalid semantic finding metadata")
		}
	}
	return nil
}
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.once.Do(func() {
		m.closed.Store(true)
		for _, p := range m.plugins {
			_ = p.conn.Close()
		}
	})
	return nil
}
