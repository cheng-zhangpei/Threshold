// Package semantic 提取完整消息并执行配置的基础身份/语义检查，不保证识别恶意意图。
// 调用者必须先完成协议分帧；任意 TCP chunk、SSE 分片不能作为完整消息传入。
package semantic

import (
	"Threshold/server/security/semanticpipeline"
	"fmt"
	"path"
	"strings"
)

// Direction 表示完整应用消息的方向，不表示连接发起方向。
type Direction string

const (
	Request             Direction = "request"
	Response            Direction = "response"
	UserAgentJSON                 = "user_agent_json"
	AgentAgentJSON                = "agent_agent_json"
	MCPToolsJSON                  = "mcp_tools_json"
	A2ATextJSON                   = "a2a_text_json"
	DefaultMaxBodyBytes           = 256 << 10
	MaxBodyBytes                  = 1 << 20
	MaxMessages                   = 128
	MaxContentBytes               = 64 << 10
	maxIdentifierBytes            = 256
	maxParsers                    = 128
)

// Config 独立控制语义解析。关闭时完全不检查、也不解释输入正文。
type Config struct {
	Enabled  bool            `yaml:"enabled" json:"enabled"`
	Parsers  []Spec          `yaml:"parsers" json:"parsers"`
	Identity *IdentityPolicy `yaml:"identity,omitempty" json:"identity,omitempty"`
	Profiles []Profile       `yaml:"profiles,omitempty" json:"profiles,omitempty"`
	// ExternalPlugins 选择进程外语义算法；发布配置不允许把算法代码加载进网关。
	ExternalPlugins *semanticpipeline.Config `yaml:"external_plugins,omitempty" json:"external_plugins,omitempty"`
}

// Spec 将一个解析器绑定到应用、路径和单一方向。两个重叠绑定会在加载时拒绝。
// PathPrefix 按路径段匹配；例如 /chat 匹配 /chat/turn，不匹配 /chatty。
type Spec struct {
	Name            string    `yaml:"name" json:"name"`
	Kind            string    `yaml:"kind" json:"kind"`
	AppID           string    `yaml:"app_id" json:"app_id"`
	PathPrefix      string    `yaml:"path_prefix" json:"path_prefix"`
	Direction       Direction `yaml:"direction" json:"direction"`
	MaxBodyBytes    int       `yaml:"max_body_bytes" json:"max_body_bytes"`
	Profile         string    `yaml:"profile,omitempty" json:"profile,omitempty"`
	SemanticProfile string    `yaml:"semantic_profile,omitempty" json:"semantic_profile,omitempty"`
	// PeerID 来自管理员而不是正文，适配没有 sender/recipient 字段的标准协议。
	PeerID            string `yaml:"peer_id,omitempty" json:"peer_id,omitempty"`
	ResponseTimeoutMS int    `yaml:"response_timeout_ms,omitempty" json:"response_timeout_ms,omitempty"`
}

// Input 的 ConnID、DeviceUUID、AppID 必须由网关提供，不得从正文复制。
// Path 使用协议 Adapter 已解析的路径（不含 query），本包不重复 URL 解码。
type Input struct {
	AppID      string
	Path       string
	Direction  Direction
	Body       []byte
	ConnID     string
	DeviceUUID string
	// Anchor 仅由统一执行器从本次已批准请求提取，正文不能设置。
	Anchor *ExchangeAnchor
}

// Claims 全部来自不可信正文；Trusted 固定为 false，不因 role/system 等文本升级。
// 即使这些字符串与真实身份相同，也必须在本包之外独立验证后才能用于授权。
type Claims struct {
	AgentID   string `json:"agent_id,omitempty"`
	MessageID string `json:"message_id,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	Sender    string `json:"sender,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	Role      string `json:"role,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Trusted   bool   `json:"trusted"`
}

// Event 区分网关提供的连接事实与正文声明；不包含恶意评分或执行许可。
type Event struct {
	ParserName   string    `json:"parser_name"`
	ParserKind   string    `json:"parser_kind"`
	AppID        string    `json:"app_id"`
	Path         string    `json:"path"`
	Direction    Direction `json:"direction"`
	ConnID       string    `json:"conn_id"`
	DeviceUUID   string    `json:"device_uuid"`
	MessageIndex int       `json:"message_index"`
	Content      string    `json:"content"`
	Claims       Claims    `json:"claims"`
	// Identity 只由管理员绑定及本地授权检查产生，绝不从 JSON 正文反序列化。
	Identity *VerifiedIdentity `json:"identity,omitempty"`
	// Operation 是协议还原的动作事实，不是许可。后端文本始终不可信。
	Operation *ProtocolOperation `json:"operation,omitempty"`
}

// Manager 持有配置快照，构造后不修改，允许并发 Parse。
type Manager struct {
	enabled        bool
	parsers        []Spec
	identities     map[identityKey]IdentityBinding
	frameworks     map[string]*Framework
	protocols      map[string]ProtocolPlugin
	externalConfig *semanticpipeline.Config
	external       *semanticpipeline.Manager
}

// NewManager 验证启用配置并复制所有绑定。appIDs 是运行时已配置应用的 ID 集合。
// 禁用配置不验证休眠绑定，便于配置保留；重新启用时必须重新构造并验证。
func NewManager(cfg Config, appIDs []string) (*Manager, error) {
	return NewManagerWithRegistry(cfg, appIDs, DefaultRegistry())
}

// NewManagerWithRegistry 为内置开发者提供注册入口；运行时 YAML 只能选择已编译注册
// 的方法，不能上传任意代码。Registry 构造阶段复制，发布后不再跟踪其变更。
func NewManagerWithRegistry(cfg Config, appIDs []string, registry *Registry) (*Manager, error) {
	m := &Manager{enabled: cfg.Enabled, protocols: defaultProtocols()}
	if !cfg.Enabled {
		return m, nil
	}
	if cfg.ExternalPlugins != nil {
		if err := semanticpipeline.ValidateConfig(*cfg.ExternalPlugins); err != nil {
			return nil, err
		}
		cloned := semanticpipeline.CloneConfig(*cfg.ExternalPlugins)
		m.externalConfig = &cloned
	}
	if len(cfg.Parsers) > maxParsers {
		return nil, fmt.Errorf("semantic: too many parsers (maximum %d)", maxParsers)
	}
	apps := make(map[string]bool, len(appIDs))
	for _, id := range appIDs {
		apps[id] = true
	}
	names := make(map[string]bool, len(cfg.Parsers))
	for _, spec := range cfg.Parsers {
		if spec.SemanticProfile != "" {
			found := false
			if m.externalConfig != nil && m.externalConfig.Enabled {
				for _, p := range m.externalConfig.Profiles {
					if p.Name == spec.SemanticProfile {
						found = true
					}
				}
			}
			if !found || cfg.Identity == nil || !cfg.Identity.Enabled {
				return nil, fmt.Errorf("semantic: semantic_profile requires configured external profile and identity")
			}
		}
		if strings.TrimSpace(spec.Name) == "" || len(spec.Name) > maxIdentifierBytes {
			return nil, fmt.Errorf("semantic: parser name must contain 1..%d bytes", maxIdentifierBytes)
		}
		if names[spec.Name] {
			return nil, fmt.Errorf("semantic: duplicate parser name %q", spec.Name)
		}
		names[spec.Name] = true
		if spec.Kind != UserAgentJSON && spec.Kind != AgentAgentJSON && m.protocols[spec.Kind] == nil {
			return nil, fmt.Errorf("semantic: parser %q has unknown kind %q", spec.Name, spec.Kind)
		}
		if plugin := m.protocols[spec.Kind]; plugin != nil {
			if err := plugin.Validate(spec); err != nil {
				return nil, err
			}
			if cfg.Identity == nil || !cfg.Identity.Enabled {
				return nil, fmt.Errorf("semantic: protocol plugins require enabled identity")
			}
		}
		if spec.AppID == "" || !apps[spec.AppID] {
			return nil, fmt.Errorf("semantic: parser %q references unknown app %q", spec.Name, spec.AppID)
		}
		if spec.Direction != Request && spec.Direction != Response {
			return nil, fmt.Errorf("semantic: parser %q has invalid direction", spec.Name)
		}
		prefix := strings.TrimSuffix(spec.PathPrefix, "/")
		if spec.PathPrefix == "/" {
			prefix = "/"
		}
		if !strings.HasPrefix(prefix, "/") || len(prefix) > 2048 || strings.ContainsAny(prefix, "?#\\") || path.Clean(prefix) != prefix {
			return nil, fmt.Errorf("semantic: parser %q requires a canonical absolute path prefix", spec.Name)
		}
		spec.PathPrefix = prefix
		if spec.MaxBodyBytes == 0 {
			spec.MaxBodyBytes = DefaultMaxBodyBytes
		}
		if spec.MaxBodyBytes < 1 || spec.MaxBodyBytes > MaxBodyBytes {
			return nil, fmt.Errorf("semantic: parser %q max_body_bytes must be 1..%d", spec.Name, MaxBodyBytes)
		}
		for _, prev := range m.parsers {
			if prev.AppID == spec.AppID && prev.Direction == spec.Direction && (matchesPath(prev.PathPrefix, spec.PathPrefix) || matchesPath(spec.PathPrefix, prev.PathPrefix)) {
				return nil, fmt.Errorf("semantic: parsers %q and %q have overlapping scopes", prev.Name, spec.Name)
			}
		}
		m.parsers = append(m.parsers, spec)
	}
	if err := m.configureIdentity(cfg.Identity, apps); err != nil {
		return nil, err
	}
	// 标准协议子集必须同时保护请求和响应，且必须指向同一配置对端。
	// 禁止“只检查响应”或意外漏掉返回通道；旧 JSON 契约保持原有配置兼容。
	for _, spec := range m.parsers {
		if m.protocols[spec.Kind] == nil {
			continue
		}
		paired := false
		for _, other := range m.parsers {
			if other.Kind == spec.Kind && other.AppID == spec.AppID && other.PathPrefix == spec.PathPrefix && other.PeerID == spec.PeerID && other.Direction != spec.Direction {
				paired = true
			}
		}
		if !paired {
			return nil, fmt.Errorf("semantic: protocol plugin requires matching request/response peer scopes")
		}
	}
	if err := m.configureFrameworks(cfg.Profiles, registry); err != nil {
		return nil, err
	}
	return m, nil
}

// ProtocolKind 仅查管理员配置，不读取正文，也不根据客户端声明自动选择协议。
func (m *Manager) ProtocolKind(appID, path string) string {
	if m == nil || !m.enabled {
		return ""
	}
	for _, spec := range m.parsers {
		if spec.AppID == appID && matchesPath(spec.PathPrefix, path) && m.protocols[spec.Kind] != nil {
			return spec.Kind
		}
	}
	return ""
}

// 响应预算来自与请求配对的配置，不取客户端 Header；0 使用 30 秒默认值。
func (m *Manager) ProtocolResponseBudget(appID, path string) (int, int) {
	if m != nil && m.enabled {
		for _, spec := range m.parsers {
			if spec.AppID == appID && spec.Direction == Response && matchesPath(spec.PathPrefix, path) && m.protocols[spec.Kind] != nil {
				timeout := spec.ResponseTimeoutMS
				if timeout == 0 {
					timeout = 30000
				}
				return timeout, spec.MaxBodyBytes
			}
		}
	}
	return 30000, DefaultMaxBodyBytes
}

func matchesPath(prefix, candidate string) bool {
	return (prefix == "/" && strings.HasPrefix(candidate, "/")) || candidate == prefix || strings.HasPrefix(candidate, prefix+"/")
}

// Matches 只检查启用状态和作用域，不读取正文。运行时可在转发请求前检查是否需要
// 响应解码器，防止响应解析绑定在缺少完整响应正文时被静默跳过。
func (m *Manager) Matches(in Input) bool {
	if m == nil || !m.enabled {
		return false
	}
	for _, spec := range m.parsers {
		if spec.AppID == in.AppID && spec.Direction == in.Direction && matchesPath(spec.PathPrefix, in.Path) {
			return true
		}
	}
	return false
}

// RequiresApp 判断应用是否要求语义解析，不依赖尚不可见的路径或消息方向。
// Generic 或未实现增量分帧的流式入口应据此拒绝受保护应用的不可解析流量，
// 而不是把“无法确定 scope”解释成“无需检查”。未绑定应用不受影响。
func (m *Manager) RequiresApp(appID string) bool {
	if m == nil || !m.enabled {
		return false
	}
	for _, spec := range m.parsers {
		if spec.AppID == appID {
			return true
		}
	}
	return false
}

// Parse 只处理选中 scope 的完整消息。未启用或未匹配返回 nil,nil；格式失败不返回部分事件。
// 错误不会回显正文，避免把任务内容或秘密写入日志。
func (m *Manager) Parse(in Input) ([]Event, error) {
	if m == nil || !m.enabled {
		return nil, nil
	}
	for _, spec := range m.parsers {
		if spec.AppID != in.AppID || spec.Direction != in.Direction || !matchesPath(spec.PathPrefix, in.Path) {
			continue
		}
		if len(in.Body) > spec.MaxBodyBytes {
			return nil, fmt.Errorf("semantic: parser %q body exceeds %d bytes", spec.Name, spec.MaxBodyBytes)
		}
		root, err := parseObject(in.Body)
		if err != nil {
			return nil, fmt.Errorf("semantic: parser %q: %w", spec.Name, err)
		}
		// 身份安全模式采用固定消息契约，拒绝未建模字段。否则后端可能执行
		// 隐藏在额外 tool_calls/system_prompt 中、而网关没有检查的另一项操作。
		// 旧的仅解析模式仍允许扩展字段，不能宣称它提供同样的安全保障。
		if m.identities != nil && m.protocols[spec.Kind] == nil {
			if err := validateEnvelope(root, spec.Kind); err != nil {
				return nil, err
			}
		}
		base := Event{ParserName: spec.Name, ParserKind: spec.Kind, AppID: in.AppID, Path: in.Path, Direction: in.Direction, ConnID: in.ConnID, DeviceUUID: in.DeviceUUID}
		var events []Event
		if plugin := m.protocols[spec.Kind]; plugin != nil {
			events, err = plugin.Parse(root, base, spec, in)
		} else if spec.Kind == UserAgentJSON {
			events, err = parseUserAgent(root, base)
		} else {
			events, err = parseAgentAgent(root, base)
		}
		if err != nil {
			return nil, fmt.Errorf("semantic: parser %q: %w", spec.Name, err)
		}
		return events, nil
	}
	return nil, nil
}
