package semanticservice

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"unicode/utf8"

	"Threshold/pkg/proto/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	MaxDocumentBytes = 1 << 20
	MaxConfigBytes   = 64 << 10
	MaxMessageBytes  = 256 << 10
	MaxMessages      = 1024
	PluginName       = "threshold-semantic"
)

// GRPCServer 无可变配置：每次 RPC 构建独立规则，避免热更新污染旧请求。
type GRPCServer struct {
	pb.UnimplementedAgentSemanticPluginServer
}

func NewGRPCServer() *GRPCServer { return &GRPCServer{} }

func (*GRPCServer) GetInfo(ctx context.Context, req *pb.SemanticInfoRequest) (*pb.SemanticInfoReply, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request required")
	}
	// 初始化时预检配置，但不保存它；后续 RPC 仍使用各自代际的不可变配置。
	if _, err := decodeConfig(req.ConfigJson); err != nil {
		return nil, err
	}
	return &pb.SemanticInfoReply{Name: PluginName, Version: "1.0.0", ApiVersion: "threshold.agent.semantic.v1", Capabilities: []string{"analyze", "transform", "validate"}, Ready: true}, nil
}

// checkJSON 拒绝重复键、无效 UTF-8 和过深嵌套；标准库默认会接受重复键。
func checkJSON(data []byte) error {
	if !utf8.Valid(data) {
		return status.Error(codes.InvalidArgument, "invalid JSON encoding")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	var value func(int) error
	value = func(depth int) error {
		if depth > 16 {
			return io.ErrUnexpectedEOF
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := t.(json.Delim); ok {
			switch delimiter {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					key, err := d.Token()
					if err != nil {
						return err
					}
					name, ok := key.(string)
					if !ok || seen[name] {
						return io.ErrUnexpectedEOF
					}
					seen[name] = true
					if err := value(depth + 1); err != nil {
						return err
					}
				}
			case '[':
				for d.More() {
					if err := value(depth + 1); err != nil {
						return err
					}
				}
			default:
				return io.ErrUnexpectedEOF
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := value(0); err != nil {
		return status.Error(codes.InvalidArgument, "invalid JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return status.Error(codes.InvalidArgument, "invalid JSON")
	}
	return nil
}

func strictDecode(data []byte, target any) error {
	if err := checkJSON(data); err != nil {
		return err
	}
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return status.Error(codes.InvalidArgument, "expected JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return status.Error(codes.InvalidArgument, "invalid JSON schema")
	}
	return nil
}

func decodeRequest(ctx context.Context, req *pb.SemanticRequest) (*Engine, Document, error) {
	if err := ctx.Err(); err != nil {
		return nil, Document{}, status.FromContextError(err).Err()
	}
	if req == nil {
		return nil, Document{}, status.Error(codes.InvalidArgument, "request required")
	}
	if len(req.DocumentJson) > MaxDocumentBytes || len(req.ConfigJson) > MaxConfigBytes {
		return nil, Document{}, status.Error(codes.ResourceExhausted, "request size limit exceeded")
	}
	var document Document
	if err := strictDecode(req.DocumentJson, &document); err != nil {
		return nil, Document{}, err
	}
	if document.Messages == nil || len(document.Messages) > MaxMessages {
		return nil, Document{}, status.Error(codes.InvalidArgument, "invalid message count")
	}
	seen := map[string]bool{}
	for _, m := range document.Messages {
		if m.ID == "" || len(m.ID) > 2048 || seen[m.ID] || len(m.Text) > MaxMessageBytes {
			return nil, Document{}, status.Error(codes.InvalidArgument, "invalid message")
		}
		seen[m.ID] = true
	}
	engine, err := decodeConfig(req.ConfigJson)
	if err != nil {
		return nil, Document{}, err
	}
	return engine, document, nil
}

func decodeConfig(data []byte) (*Engine, error) {
	if len(data) > MaxConfigBytes {
		return nil, status.Error(codes.ResourceExhausted, "configuration size limit exceeded")
	}
	var config Config
	if len(data) != 0 {
		if err := strictDecode(data, &config); err != nil {
			return nil, err
		}
	}
	engine, err := NewEngine(config)
	// 不把正则、原文或引擎内部错误回传给调用方。
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid semantic configuration")
	}
	return engine, nil
}

func wireFindings(findings []Finding) []*pb.SemanticFinding {
	out := make([]*pb.SemanticFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, &pb.SemanticFinding{Plugin: PluginName, Code: f.Code, Severity: "warning"})
	}
	return out
}

func (*GRPCServer) Analyze(ctx context.Context, req *pb.SemanticRequest) (*pb.SemanticAnalyzeReply, error) {
	e, d, err := decodeRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	return &pb.SemanticAnalyzeReply{Findings: wireFindings(e.Analyze(d))}, nil
}

func (*GRPCServer) Transform(ctx context.Context, req *pb.SemanticRequest) (*pb.SemanticTransformReply, error) {
	e, d, err := decodeRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	transformed, findings := e.Transform(d)
	data, err := json.Marshal(transformed)
	if err != nil {
		return nil, status.Error(codes.Internal, "transformation failed")
	}
	if len(data) > MaxDocumentBytes {
		return nil, status.Error(codes.ResourceExhausted, "transformed document size limit exceeded")
	}
	return &pb.SemanticTransformReply{DocumentJson: data, Findings: wireFindings(findings)}, nil
}

func (*GRPCServer) Validate(ctx context.Context, req *pb.SemanticRequest) (*pb.SemanticValidateReply, error) {
	e, d, err := decodeRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	findings := e.Validate(d)
	return &pb.SemanticValidateReply{Valid: len(findings) == 0, Findings: wireFindings(findings)}, nil
}
