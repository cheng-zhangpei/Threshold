package semantic

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

// ProtocolPlugin 将协议还原和该协议的动作授权放在一个单元中。它不是网络栈：
// 仅接收已分帧的完整 JSON。所有实现仍必须经过内核设备绑定、Peer 白名单和 Filter。
// 配置只能选择编译时提供的实现，不加载 YAML 指定的代码，也不信任服务端工具描述。
type ProtocolPlugin interface {
	Validate(Spec) error
	Parse(map[string]any, Event, Spec, Input) ([]Event, error)
	Authorize(IdentityBinding, Event, Input) error
}

// ProtocolOperation 保留真实协议中的动作及参数。JSON 字符串不可变，避免 Filter
// 修改参数后让后续检查与 Sender 发送的正文分叉；它是证据而非已授予的权限。
type ProtocolOperation struct {
	Protocol      string `json:"protocol"`
	Version       string `json:"version"`
	RPCID         string `json:"rpc_id"`
	Method        string `json:"method"`
	Action        string `json:"action"`
	ArgumentsJSON string `json:"arguments_json,omitempty"`
	ContextID     string `json:"context_id,omitempty"`
	// ConfiguredPeer 不来自消息正文；不能放进 Claims 冒充发送方声明。
	ConfiguredPeer string `json:"configured_peer"`
	ResultKind     string `json:"result_kind,omitempty"` // result、rpc_error 或 tool_error；不是授权结果
}

// ExchangeAnchor 仅在同一请求的执行栈存活，不作为会话缓存或重放去重机制。
// 字段不导出，调用者只能从请求事件构造；网关不从响应补建锚点。
type ExchangeAnchor struct {
	operation  ProtocolOperation
	peer, task string
}

func NewExchangeAnchor(events []Event) *ExchangeAnchor {
	if len(events) != 1 || events[0].Operation == nil || events[0].Identity == nil {
		return nil
	}
	return &ExchangeAnchor{operation: *events[0].Operation, peer: events[0].Identity.PeerID, task: events[0].Claims.TaskID}
}

func defaultProtocols() map[string]ProtocolPlugin {
	return map[string]ProtocolPlugin{MCPToolsJSON: &rpcProtocol{kind: MCPToolsJSON, version: "2025-11-25"}, A2ATextJSON: &rpcProtocol{kind: A2ATextJSON, version: "0.3.0"}}
}

type rpcProtocol struct{ kind, version string }

func (p *rpcProtocol) Validate(s Spec) error {
	if s.ResponseTimeoutMS < 0 || s.ResponseTimeoutMS > 120000 {
		return fmt.Errorf("semantic: response_timeout_ms must be 0..120000")
	}
	if !validIdentity(s.PeerID) {
		return fmt.Errorf("semantic: protocol plugin requires configured peer_id")
	}
	return nil
}

func (p *rpcProtocol) Authorize(b IdentityBinding, event Event, in Input) error {
	if event.Operation == nil || event.Operation.ConfiguredPeer == "" {
		return fmt.Errorf("missing protocol operation")
	}
	if b.SubjectKind != "agent" && p.kind == MCPToolsJSON {
		return fmt.Errorf("tool invocation requires agent binding")
	}
	for _, action := range b.AllowedActions {
		if action == event.Operation.Action {
			return nil
		}
	}
	return fmt.Errorf("protocol action not allowed")
}

// rpcID 保留字符串/数字的类型差异；限制为 JS 安全整数，避免网关和常见 SDK
// 在大整数、指数或小数上的解释不一致。它不代替唯一性/重放保护。
func rpcID(value any) (string, error) {
	switch id := value.(type) {
	case string:
		if !validIdentity(id) {
			break
		}
		return "s:" + id, nil
	case json.Number:
		n, ok := new(big.Int).SetString(string(id), 10)
		if ok && n.BitLen() <= 53 && !strings.ContainsAny(string(id), ".eE") {
			return "n:" + n.String(), nil
		}
	}
	return "", fmt.Errorf("invalid JSON-RPC id")
}

func fields(obj map[string]any, allowed ...string) error {
	for key := range obj {
		found := false
		for _, item := range allowed {
			if key == item {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("protocol field outside supported contract")
		}
	}
	return nil
}

func object(v any) (map[string]any, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("protocol requires object")
	}
	return obj, nil
}

func encoded(value any) string { raw, _ := json.Marshal(value); return string(raw) }

func (p *rpcProtocol) Parse(root map[string]any, base Event, spec Spec, in Input) ([]Event, error) {
	if root["jsonrpc"] != "2.0" {
		return nil, fmt.Errorf("JSON-RPC 2.0 required")
	}
	id, err := rpcID(root["id"])
	if err != nil {
		return nil, err
	}
	op := &ProtocolOperation{Protocol: p.kind, Version: p.version, RPCID: id, ConfiguredPeer: spec.PeerID}
	base.Operation = op
	if in.Direction == Request {
		if err := fields(root, "jsonrpc", "id", "method", "params"); err != nil {
			return nil, err
		}
		method, err := stringField(root, "method", true, maxIdentifierBytes)
		if err != nil {
			return nil, err
		}
		op.Method = method
		params, err := object(root["params"])
		if err != nil {
			return nil, err
		}
		if p.kind == MCPToolsJSON {
			// tools/call 专用保护 Profile，不冒充完整 MCP 生命周期/传输代理。
			if method != "tools/call" {
				return nil, fmt.Errorf("unsupported MCP method")
			}
			if err := fields(params, "name", "arguments"); err != nil {
				return nil, err
			}
			name, err := stringField(params, "name", true, 128)
			if err != nil {
				return nil, err
			}
			for _, c := range name {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
					return nil, fmt.Errorf("unsupported tool name")
				}
			}
			args := map[string]any{}
			if value, exists := params["arguments"]; exists {
				args, err = object(value)
				if err != nil {
					return nil, err
				}
			}
			op.Action, op.ArgumentsJSON, base.Content = method+":"+name, encoded(args), encoded(args)
		} else {
			if method != "message/send" {
				return nil, fmt.Errorf("unsupported A2A method")
			}
			if err := fields(params, "message"); err != nil {
				return nil, err
			}
			op.Action = method
			if err := parseA2AMessage(params["message"], &base, "user"); err != nil {
				return nil, err
			}
			// 尚无远端 Task/Context 的主体归属存储，不能凭正文 ID 授权访问
			// 已有任务。当前只接纳无状态文本调用，避免把关联误当成任务授权。
			if base.Claims.TaskID != "" || op.ContextID != "" {
				return nil, fmt.Errorf("stateful A2A task/context not supported")
			}
		}
	} else {
		if err := fields(root, "jsonrpc", "id", "result", "error"); err != nil {
			return nil, err
		}
		anchor := in.Anchor
		if anchor == nil || anchor.operation.Protocol != p.kind || anchor.operation.RPCID != id || anchor.peer != spec.PeerID {
			return nil, fmt.Errorf("response does not match authorized request")
		}
		*op = anchor.operation
		op.ResultKind = "result"
		_, hasResult := root["result"]
		_, hasError := root["error"]
		if hasResult == hasError {
			return nil, fmt.Errorf("response requires exactly one result or error")
		}
		if hasError {
			op.ResultKind = "rpc_error"
			failure, err := object(root["error"])
			if err != nil {
				return nil, err
			}
			if err := fields(failure, "code", "message"); err != nil {
				return nil, err
			}
			if _, ok := failure["code"].(json.Number); !ok {
				return nil, fmt.Errorf("invalid error code")
			}
			if _, err := rpcID(failure["code"]); err != nil {
				return nil, err
			}
			text, err := stringField(failure, "message", true, MaxContentBytes)
			if err != nil {
				return nil, err
			}
			base.Content = text
		} else if p.kind == MCPToolsJSON {
			result, err := object(root["result"])
			if err != nil {
				return nil, err
			}
			if err := fields(result, "content", "structuredContent", "isError"); err != nil {
				return nil, err
			}
			parts, ok := result["content"].([]any)
			if !ok || len(parts) > MaxMessages {
				return nil, fmt.Errorf("MCP content array required")
			}
			texts := []string{}
			for _, item := range parts {
				part, err := object(item)
				if err != nil {
					return nil, err
				}
				if err := fields(part, "type", "text"); err != nil {
					return nil, err
				}
				if part["type"] != "text" {
					return nil, fmt.Errorf("only text tool results supported")
				}
				text, err := stringField(part, "text", false, MaxContentBytes)
				if err != nil {
					return nil, err
				}
				texts = append(texts, text)
			}
			if flag, exists := result["isError"]; exists {
				if _, ok := flag.(bool); !ok {
					return nil, fmt.Errorf("invalid isError")
				}
				if flag == true {
					op.ResultKind = "tool_error"
				}
			}
			if structured, exists := result["structuredContent"]; exists {
				if _, err := object(structured); err != nil {
					return nil, err
				}
				texts = append(texts, encoded(structured))
			}
			base.Content = strings.Join(texts, "\n")
		} else {
			if err := parseA2AMessage(root["result"], &base, "agent"); err != nil {
				return nil, err
			}
			if base.Claims.TaskID != anchor.task || op.ContextID != anchor.operation.ContextID {
				return nil, fmt.Errorf("A2A task/context changed")
			}
		}
	}
	return []Event{base}, nil
}

func parseA2AMessage(raw any, base *Event, role string) error {
	message, err := object(raw)
	if err != nil {
		return err
	}
	if err := fields(message, "kind", "role", "messageId", "taskId", "contextId", "parts"); err != nil {
		return err
	}
	if message["kind"] != "message" || message["role"] != role {
		return fmt.Errorf("A2A message kind/role not supported")
	}
	base.Claims.MessageID, err = stringField(message, "messageId", true, maxIdentifierBytes)
	if err != nil {
		return err
	}
	base.Claims.TaskID, err = stringField(message, "taskId", false, maxIdentifierBytes)
	if err != nil {
		return err
	}
	base.Operation.ContextID, err = stringField(message, "contextId", false, maxIdentifierBytes)
	if err != nil {
		return err
	}
	base.Claims.Role = role
	parts, ok := message["parts"].([]any)
	if !ok || len(parts) == 0 || len(parts) > MaxMessages {
		return fmt.Errorf("A2A parts must be bounded nonempty array")
	}
	texts := []string{}
	for _, rawPart := range parts {
		part, err := object(rawPart)
		if err != nil {
			return err
		}
		if err := fields(part, "kind", "text"); err != nil {
			return err
		}
		if part["kind"] != "text" {
			return fmt.Errorf("only A2A text parts supported")
		}
		text, err := stringField(part, "text", true, MaxContentBytes)
		if err != nil {
			return err
		}
		texts = append(texts, text)
	}
	base.Content = strings.Join(texts, "\n")
	return nil
}
