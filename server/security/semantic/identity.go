package semantic

import (
	"Threshold/server/security/semanticpipeline"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IdentityPolicy 将网关已认证的设备凭据映射到通信主体，而非相信正文或 Header。
// 一个设备在一个 App 内只能代表一个主体；共享设备上的不同进程不能靠本策略区分。
// Enabled=false 保留原来的仅解析模式，绝不据此产生 VerifiedIdentity。
type IdentityPolicy struct {
	Enabled  bool              `yaml:"enabled" json:"enabled"`
	Bindings []IdentityBinding `yaml:"bindings" json:"bindings"`
}

type IdentityBinding struct {
	DeviceUUID   string   `yaml:"device_uuid" json:"device_uuid"`
	AppID        string   `yaml:"app_id" json:"app_id"`
	TenantID     string   `yaml:"tenant_id" json:"tenant_id"`
	SubjectID    string   `yaml:"subject_id" json:"subject_id"`
	SubjectKind  string   `yaml:"subject_kind" json:"subject_kind"` // user 或 agent
	AllowedPeers []string `yaml:"allowed_peers" json:"allowed_peers"`
	// AllowedActions 是协议动作的精确白名单，例如 tools/call:search。
	// 不支持通配；普通自定义消息协议不依赖此字段。
	AllowedActions []string `yaml:"allowed_actions,omitempty" json:"allowed_actions,omitempty"`
}

// VerifiedIdentity 是网关的配置背书：Subject 是连接代表的调用者，Peer 是获准的
// 对端 Agent。它不是远端 Agent 的密码学证明，更不等于消息内容可信。
type VerifiedIdentity struct {
	TenantID    string `json:"tenant_id"`
	SubjectID   string `json:"subject_id"`
	SubjectKind string `json:"subject_kind"`
	PeerID      string `json:"peer_id"`
}

type identityKey struct{ app, device string }

// RequiresIdentity 的应用采用默认拒绝：没有显式消息绑定的路径也不能走普通 HTTP。
// 这样业务端的路径别名、替代入口不会把身份检查变成可选项。
func (m *Manager) RequiresIdentity(app string) bool {
	return m != nil && m.identities != nil && m.RequiresApp(app)
}

func validIdentity(s string) bool {
	if s == "" || len(s) > maxIdentifierBytes || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (m *Manager) configureIdentity(policy *IdentityPolicy, apps map[string]bool) error {
	if policy == nil || !policy.Enabled {
		return nil
	}
	if len(policy.Bindings) > 4096 {
		return fmt.Errorf("semantic identity: too many bindings")
	}
	m.identities = make(map[identityKey]IdentityBinding, len(policy.Bindings))
	for _, b := range policy.Bindings {
		if !apps[b.AppID] || !m.RequiresApp(b.AppID) || !validIdentity(b.DeviceUUID) || !validIdentity(b.TenantID) || !validIdentity(b.SubjectID) || (b.SubjectKind != "user" && b.SubjectKind != "agent") {
			return fmt.Errorf("semantic identity: invalid binding")
		}
		key := identityKey{b.AppID, b.DeviceUUID}
		if _, ok := m.identities[key]; ok {
			return fmt.Errorf("semantic identity: duplicate app/device binding")
		}
		if len(b.AllowedPeers) == 0 || len(b.AllowedPeers) > 128 {
			return fmt.Errorf("semantic identity: requires 1..128 explicit peers")
		}
		seen := map[string]bool{}
		for _, peer := range b.AllowedPeers {
			if !validIdentity(peer) || seen[peer] {
				return fmt.Errorf("semantic identity: invalid or duplicate peer")
			}
			seen[peer] = true
		}
		b.AllowedPeers = append([]string(nil), b.AllowedPeers...)
		if len(b.AllowedActions) > 128 {
			return fmt.Errorf("semantic identity: too many actions")
		}
		actions := map[string]bool{}
		for _, action := range b.AllowedActions {
			if !validIdentity(action) || actions[action] {
				return fmt.Errorf("semantic identity: invalid or duplicate action")
			}
			actions[action] = true
		}
		b.AllowedActions = append([]string(nil), b.AllowedActions...)
		m.identities[key] = b
	}
	// 响应授权必须有相同作用域的请求作为锚点；否则无法在后端产生效果前验证调用者，
	// 也无法保证响应没有换成另一个虽然在白名单内、却不是本次请求的 Agent。
	for _, output := range m.parsers {
		if output.Direction != Response {
			continue
		}
		found := false
		for _, input := range m.parsers {
			if input.Direction == Request && input.AppID == output.AppID && input.PathPrefix == output.PathPrefix && input.Kind == output.Kind {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("semantic identity: response binding requires matching request binding")
		}
	}
	return nil
}

// Authorize 在插件与后端之前建立身份边界。expectedPeer 仅用于响应，来自本次已授权
// 请求，不从响应重建。Claims 永远不升级为可信；成功时另附 VerifiedIdentity。
// 本方法不做重放去重、Prompt Injection 检测或任务委托验证。
func (m *Manager) Authorize(in Input, events []Event, expectedPeer string) ([]Event, error) {
	if m == nil || m.identities == nil || !m.Matches(in) {
		return events, nil
	}
	b, ok := m.identities[identityKey{in.AppID, in.DeviceUUID}]
	if !ok || len(events) == 0 {
		return nil, fmt.Errorf("unbound caller or empty operation")
	}
	out := append([]Event(nil), events...)
	for i, event := range out {
		peer := event.Claims.AgentID
		switch event.ParserKind {
		case UserAgentJSON:
			if b.SubjectKind != "user" {
				return nil, fmt.Errorf("user-agent endpoint requires user binding")
			}
			// assistant 历史可以作为上下文，但不能被解释为服务器事实。system/tool
			// 暂不开放，防止普通用户借消息角色注入高权限指令或伪造工具结果。
			role := event.Claims.Role
			if (in.Direction == Request && role != "user" && role != "assistant") || (in.Direction == Response && role != "assistant") {
				return nil, fmt.Errorf("message role not allowed")
			}
		case AgentAgentJSON:
			if b.SubjectKind != "agent" {
				return nil, fmt.Errorf("agent-agent endpoint requires agent binding")
			}
			if in.Direction == Request {
				if event.Claims.Sender != b.SubjectID {
					return nil, fmt.Errorf("sender does not match authenticated binding")
				}
				peer = event.Claims.Recipient
			} else {
				if event.Claims.Recipient != b.SubjectID {
					return nil, fmt.Errorf("response recipient does not match caller")
				}
				peer = event.Claims.Sender
			}
		default:
			// 标准协议不自行声明可信调用者；动作还原和协议特有安全校验由
			// 同一个 ProtocolPlugin 提供，设备/App 绑定与最终白名单仍由内核强制。
			plugin := m.protocols[event.ParserKind]
			if plugin == nil {
				return nil, fmt.Errorf("protocol plugin unavailable")
			}
			if err := plugin.Authorize(b, event, in); err != nil {
				return nil, err
			}
			if event.Operation == nil {
				return nil, fmt.Errorf("protocol plugin omitted operation")
			}
			peer = event.Operation.ConfiguredPeer
		}
		allowed := false
		for _, candidate := range b.AllowedPeers {
			if candidate == peer {
				allowed = true
				break
			}
		}
		if !allowed || (in.Direction == Response && (expectedPeer == "" || peer != expectedPeer)) {
			return nil, fmt.Errorf("peer not allowed or response peer mismatch")
		}
		out[i].Identity = &VerifiedIdentity{TenantID: b.TenantID, SubjectID: b.SubjectID, SubjectKind: b.SubjectKind, PeerID: peer}
	}
	return out, nil
}

// CloneConfig 深拷贝所有切片，避免调用方在 Reload 后改动已发布的授权快照。
func CloneConfig(cfg Config) Config {
	if cfg.ExternalPlugins != nil {
		p := semanticpipeline.CloneConfig(*cfg.ExternalPlugins)
		cfg.ExternalPlugins = &p
	}
	cfg.Parsers = append([]Spec(nil), cfg.Parsers...)
	cfg.Profiles = cloneProfiles(cfg.Profiles)
	if cfg.Identity != nil {
		p := *cfg.Identity
		p.Bindings = append([]IdentityBinding(nil), p.Bindings...)
		for i := range p.Bindings {
			p.Bindings[i].AllowedPeers = append([]string(nil), p.Bindings[i].AllowedPeers...)
			p.Bindings[i].AllowedActions = append([]string(nil), p.Bindings[i].AllowedActions...)
		}
		cfg.Identity = &p
	}
	return cfg
}
