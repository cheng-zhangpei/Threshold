package runtimeplugin

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	pb "Threshold/pkg/proto/pb"
	"Threshold/server/security/semantic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

const maxPluginConfigSize = 1 << 20

type Request struct {
	RequestID      string
	ConnID         string
	DeviceUUID     string
	AppID          string
	Target         string
	Protocol       string
	Method         string
	Path           string
	Body           []byte
	SemanticEvents []semantic.Event
}

type DecisionToken struct {
	plugin        *pluginInstance
	TransactionID string
	RequestID     string
}

type Decision struct {
	Bypass     bool
	Allowed    bool
	Reason     string
	PluginName string
	CommitMode CommitMode
	Token      *DecisionToken
}

type Status struct {
	Name            string
	Sidecar         string
	Kind            string
	Endpoint        string
	Generation      string
	ConfigSHA256    string
	CommitMode      CommitMode
	ScopeAppID      string
	ScopePathPrefix string
	Ready           bool
}

type ClientFactory func(spec Spec) (pb.RuntimePluginClient, func() error, error)

type pluginInstance struct {
	spec         Spec
	instanceID   string
	client       pb.RuntimePluginClient
	close        func() error
	timeout      time.Duration
	configSHA256 string
}

type Manager struct {
	mu      sync.RWMutex
	closed  bool
	plugins []*pluginInstance
}

func NewManager(cfg *Config, appIDs []string) (*Manager, error) {
	return NewManagerWithFactory(cfg, appIDs, defaultClientFactory)
}

func NewManagerWithFactory(cfg *Config, appIDs []string, factory ClientFactory) (*Manager, error) {
	if err := ValidateConfig(cfg, appIDs); err != nil {
		return nil, err
	}
	manager := &Manager{}
	if cfg == nil || !cfg.Enabled {
		return manager, nil
	}
	if factory == nil {
		factory = defaultClientFactory
	}
	for _, spec := range cfg.Plugins {
		if !spec.Enabled {
			continue
		}
		client, closeFn, err := factory(spec)
		if err != nil {
			manager.Close()
			return nil, fmt.Errorf("runtime plugin %q dial: %w", spec.Name, err)
		}
		timeout := time.Duration(spec.TimeoutMS) * time.Millisecond
		if timeout <= 0 {
			timeout = 100 * time.Millisecond
		}
		instance := &pluginInstance{spec: spec, instanceID: spec.Name + "@" + spec.Generation, client: client, close: closeFn, timeout: timeout}
		manager.plugins = append(manager.plugins, instance)
		if err := instance.activate(); err != nil {
			manager.Close()
			return nil, err
		}
	}
	return manager, nil
}

func (p *pluginInstance) activate() error {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	info, err := p.client.GetInfo(ctx, &pb.PluginInfoRequest{})
	cancel()
	if err != nil {
		return fmt.Errorf("runtime plugin %q GetInfo: %w", p.spec.Name, err)
	}
	if info.GetName() != p.spec.Kind {
		return fmt.Errorf("runtime plugin %q kind mismatch: configured=%q remote=%q", p.spec.Name, p.spec.Kind, info.GetName())
	}
	if info.GetApiVersion() != APIVersion {
		return fmt.Errorf("runtime plugin %q API mismatch: configured=%q remote=%q", p.spec.Name, APIVersion, info.GetApiVersion())
	}
	if !contains(info.GetCapabilities(), TransactionalCapability) {
		return fmt.Errorf("runtime plugin %q does not advertise %s", p.spec.Name, TransactionalCapability)
	}
	configuration, err := loadConfigFile(p.spec.ConfigFile)
	if err != nil {
		return fmt.Errorf("runtime plugin %q config: %w", p.spec.Name, err)
	}
	digest := sha256.Sum256(configuration)
	p.configSHA256 = hex.EncodeToString(digest[:])
	ctx, cancel = context.WithTimeout(context.Background(), p.timeout)
	configured, err := p.client.Configure(ctx, &pb.PluginConfigureRequest{
		InstanceId: p.instanceID, Generation: p.spec.Generation, ConfigFormat: p.spec.ConfigFormat, Configuration: configuration,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("runtime plugin %q Configure: %w", p.spec.Name, err)
	}
	if !configured.GetReady() || configured.GetActiveGeneration() != p.spec.Generation {
		return fmt.Errorf("runtime plugin %q not ready: generation=%q reason=%q", p.spec.Name, configured.GetActiveGeneration(), configured.GetReason())
	}
	ctx, cancel = context.WithTimeout(context.Background(), p.timeout)
	status, err := p.client.GetStatus(ctx, &pb.PluginStatusRequest{InstanceId: p.instanceID})
	cancel()
	if err != nil {
		return fmt.Errorf("runtime plugin %q GetStatus: %w", p.spec.Name, err)
	}
	if !status.GetReady() || status.GetActiveGeneration() != p.spec.Generation {
		return fmt.Errorf("runtime plugin %q status is not ready: generation=%q reason=%q", p.spec.Name, status.GetActiveGeneration(), status.GetReason())
	}
	return nil
}

func (m *Manager) Decide(ctx context.Context, req Request) (Decision, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return Decision{}, fmt.Errorf("runtime plugin manager is closed")
	}
	plugin, operation, params, managed, err := m.resolve(req)
	if err != nil {
		return Decision{}, err
	}
	if !managed {
		return Decision{Bypass: true, Allowed: true}, nil
	}
	parametersJSON, err := json.Marshal(params)
	if err != nil {
		return Decision{}, fmt.Errorf("runtime plugin %q parameters: %w", plugin.spec.Name, err)
	}
	bodyJSON := ""
	if len(req.Body) > 0 && json.Valid(req.Body) {
		bodyJSON = string(req.Body)
	}
	callCtx, cancel := context.WithTimeout(ctx, plugin.timeout)
	reply, err := plugin.client.Decide(callCtx, &pb.PluginDecisionRequest{
		InstanceId:         plugin.instanceID,
		ExpectedGeneration: plugin.spec.Generation,
		Context: &pb.PluginRequestContext{RequestId: req.RequestID, ConnectionId: req.ConnID, DeviceUuid: req.DeviceUUID,
			AppId: req.AppID, Target: req.Target, Protocol: req.Protocol},
		Operation: &pb.PluginOperation{Namespace: operation.Namespace, Name: operation.Name, Method: req.Method,
			Path: req.Path, ParametersJson: string(parametersJSON), BodyJson: bodyJSON, SemanticEvents: pluginSemanticEvents(req.SemanticEvents)},
	})
	cancel()
	if err != nil {
		return Decision{}, fmt.Errorf("runtime plugin %q Decide: %w", plugin.spec.Name, err)
	}
	if reply.GetActiveGeneration() != plugin.spec.Generation {
		return Decision{}, fmt.Errorf("runtime plugin %q returned generation %q, expected %q", plugin.spec.Name, reply.GetActiveGeneration(), plugin.spec.Generation)
	}
	switch reply.GetDecision() {
	case pb.PluginDecision_PLUGIN_DECISION_DENY:
		return Decision{Allowed: false, Reason: reply.GetReason(), PluginName: plugin.spec.Name, CommitMode: plugin.spec.CommitMode}, nil
	case pb.PluginDecision_PLUGIN_DECISION_ALLOW:
		if reply.GetTransactionId() == "" {
			return Decision{}, fmt.Errorf("runtime plugin %q allowed without transaction_id", plugin.spec.Name)
		}
		return Decision{Allowed: true, Reason: reply.GetReason(), PluginName: plugin.spec.Name, CommitMode: plugin.spec.CommitMode,
			Token: &DecisionToken{plugin: plugin, TransactionID: reply.GetTransactionId(), RequestID: req.RequestID}}, nil
	default:
		return Decision{}, fmt.Errorf("runtime plugin %q returned unspecified decision", plugin.spec.Name)
	}
}

// pluginSemanticEvents 明确区分网关解析器标识和正文自称字段。
// BoundIdentity 只来自网关的管理员绑定，不代表消息内容或对端经过密码学验证。
func pluginSemanticEvents(events []semantic.Event) []*pb.PluginSemanticEvent {
	var result []*pb.PluginSemanticEvent
	for _, event := range events {
		var bound *pb.PluginBoundIdentity
		var operation *pb.PluginProtocolOperation
		if value := event.Operation; value != nil {
			operation = &pb.PluginProtocolOperation{Protocol: value.Protocol, Version: value.Version, RpcId: value.RPCID, Method: value.Method, Action: value.Action, ArgumentsJson: value.ArgumentsJSON, ContextId: value.ContextID, ConfiguredPeer: value.ConfiguredPeer, ResultKind: value.ResultKind}
		}
		if identity := event.Identity; identity != nil {
			bound = &pb.PluginBoundIdentity{TenantId: identity.TenantID, SubjectId: identity.SubjectID, SubjectKind: identity.SubjectKind, PeerId: identity.PeerID}
		}
		result = append(result, &pb.PluginSemanticEvent{
			ParserName: event.ParserName, ParserKind: event.ParserKind, Direction: string(event.Direction),
			MessageIndex: int32(event.MessageIndex), Content: event.Content,
			ClaimedAgentId: event.Claims.AgentID, ClaimedMessageId: event.Claims.MessageID,
			ClaimedTaskId: event.Claims.TaskID, ClaimedSender: event.Claims.Sender,
			ClaimedRecipient: event.Claims.Recipient, ClaimedRole: event.Claims.Role, ClaimedKind: event.Claims.Kind,
			BoundIdentity:     bound,
			ProtocolOperation: operation,
		})
	}
	return result
}

func (m *Manager) Commit(ctx context.Context, token DecisionToken) error {
	return m.finalize(ctx, token, true)
}

func (m *Manager) Abort(ctx context.Context, token DecisionToken) error {
	return m.finalize(ctx, token, false)
}

func (m *Manager) finalize(ctx context.Context, token DecisionToken, commit bool) error {
	if token.plugin == nil || token.TransactionID == "" {
		return fmt.Errorf("runtime plugin transaction token is invalid")
	}
	request := &pb.PluginFinalizeRequest{InstanceId: token.plugin.instanceID, ExpectedGeneration: token.plugin.spec.Generation,
		TransactionId: token.TransactionID, RequestId: token.RequestID}
	callCtx, cancel := context.WithTimeout(ctx, token.plugin.timeout)
	defer cancel()
	var reply *pb.PluginFinalizeReply
	var err error
	if commit {
		reply, err = token.plugin.client.Commit(callCtx, request)
	} else {
		reply, err = token.plugin.client.Abort(callCtx, request)
	}
	action := "Abort"
	if commit {
		action = "Commit"
	}
	if err != nil {
		return fmt.Errorf("runtime plugin %q %s: %w", token.plugin.spec.Name, action, err)
	}
	if !reply.GetSuccess() || reply.GetActiveGeneration() != token.plugin.spec.Generation {
		return fmt.Errorf("runtime plugin %q %s failed: generation=%q reason=%q", token.plugin.spec.Name, action, reply.GetActiveGeneration(), reply.GetReason())
	}
	return nil
}

func (m *Manager) resolve(req Request) (*pluginInstance, OperationSpec, map[string]any, bool, error) {
	normalized, err := normalizeAbsolutePath(req.Path)
	if err != nil {
		return nil, OperationSpec{}, nil, false, fmt.Errorf("runtime plugin request path: %w", err)
	}
	for _, plugin := range m.plugins {
		if plugin.spec.Scope.AppID != req.AppID || !withinPrefix(normalized, plugin.spec.Scope.PathPrefix) {
			continue
		}
		for _, operation := range plugin.spec.Operations {
			if !strings.EqualFold(operation.Method, req.Method) {
				continue
			}
			pathParams, matches := matchPattern(operation.Path, normalized)
			if !matches {
				continue
			}
			params, err := extractParams(operation.Params, pathParams, req.Body)
			if err != nil {
				return nil, OperationSpec{}, nil, true, fmt.Errorf("runtime plugin %q operation %s/%s: %w", plugin.spec.Name, operation.Namespace, operation.Name, err)
			}
			return plugin, operation, params, true, nil
		}
		return nil, OperationSpec{}, nil, true, fmt.Errorf("runtime plugin %q denied unmodeled operation %s %s", plugin.spec.Name, strings.ToUpper(req.Method), normalized)
	}
	return nil, OperationSpec{}, nil, false, nil
}

func (m *Manager) Snapshot() []Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return nil
	}
	result := make([]Status, 0, len(m.plugins))
	for _, plugin := range m.plugins {
		result = append(result, Status{Name: plugin.spec.Name, Sidecar: plugin.spec.Sidecar, Kind: plugin.spec.Kind, Endpoint: plugin.spec.Endpoint,
			Generation: plugin.spec.Generation, ConfigSHA256: plugin.configSHA256, CommitMode: plugin.spec.CommitMode,
			ScopeAppID: plugin.spec.Scope.AppID, ScopePathPrefix: plugin.spec.Scope.PathPrefix, Ready: true})
	}
	return result
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	plugins := append([]*pluginInstance(nil), m.plugins...)
	m.mu.Unlock()
	var first error
	for _, plugin := range plugins {
		if plugin.close != nil {
			if err := plugin.close(); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

func defaultClientFactory(spec Spec) (pb.RuntimePluginClient, func() error, error) {
	var transport credentials.TransportCredentials
	if spec.Transport == "insecure" {
		transport = insecure.NewCredentials()
	} else {
		caPEM, err := os.ReadFile(spec.TLS.CAFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read CA: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, nil, fmt.Errorf("parse CA certificate")
		}
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: spec.TLS.ServerName}
		if spec.TLS.CertFile != "" {
			certificate, err := tls.LoadX509KeyPair(spec.TLS.CertFile, spec.TLS.KeyFile)
			if err != nil {
				return nil, nil, fmt.Errorf("load client certificate: %w", err)
			}
			tlsConfig.Certificates = []tls.Certificate{certificate}
		}
		transport = credentials.NewTLS(tlsConfig)
	}
	conn, err := grpc.NewClient(spec.Endpoint, grpc.WithTransportCredentials(transport))
	if err != nil {
		return nil, nil, err
	}
	return pb.NewRuntimePluginClient(conn), conn.Close, nil
}

func loadConfigFile(file string) ([]byte, error) {
	if strings.TrimSpace(file) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if len(data) > maxPluginConfigSize {
		return nil, fmt.Errorf("configuration is %d bytes; limit is %d", len(data), maxPluginConfigSize)
	}
	return data, nil
}

func matchPattern(pattern, candidate string) (map[string]string, bool) {
	patternParts, candidateParts := splitPath(pattern), splitPath(candidate)
	if len(patternParts) != len(candidateParts) {
		return nil, false
	}
	params := map[string]string{}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			params[strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")] = candidateParts[index]
		} else if part != candidateParts[index] {
			return nil, false
		}
	}
	return params, true
}

func extractParams(selectors map[string]string, pathParams map[string]string, body []byte) (map[string]any, error) {
	result := make(map[string]any, len(selectors))
	needsBody := false
	for _, selector := range selectors {
		needsBody = needsBody || strings.HasPrefix(selector, "body.")
	}
	var document any
	if needsBody {
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.UseNumber()
		if err := decoder.Decode(&document); err != nil {
			return nil, fmt.Errorf("decode JSON body: %w", err)
		}
	}
	for name, selector := range selectors {
		switch {
		case strings.HasPrefix(selector, "literal:"):
			result[name] = strings.TrimPrefix(selector, "literal:")
		case strings.HasPrefix(selector, "path."):
			value, exists := pathParams[strings.TrimPrefix(selector, "path.")]
			if !exists {
				return nil, fmt.Errorf("path selector %q has no value", selector)
			}
			result[name] = value
		case strings.HasPrefix(selector, "body."):
			value, exists := jsonLookup(document, strings.Split(strings.TrimPrefix(selector, "body."), "."))
			if !exists {
				return nil, fmt.Errorf("body selector %q has no value", selector)
			}
			result[name] = value
		}
	}
	return result, nil
}

func jsonLookup(value any, parts []string) (any, bool) {
	current := value
	for _, part := range parts {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
