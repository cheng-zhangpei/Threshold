package semantic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	maxDepth        = 16
	maxObjectFields = 64
	maxJSONValues   = 8192
)

// parseObject 逐 token 验证整个文档，包括未知字段。普通 json.Unmarshal 会接受重复键，
// 不同组件可能因此解释出不同身份，所以这里在任意嵌套层都拒绝重复键和尾随文档。
func parseObject(body []byte) (map[string]any, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("JSON must be valid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	budget := maxJSONValues
	v, err := readValue(d, 0, &budget)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("JSON has trailing data")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("JSON envelope must be an object")
	}
	return obj, nil
}

func readValue(d *json.Decoder, depth int, budget *int) (any, error) {
	*budget = *budget - 1
	if *budget < 0 || depth > maxDepth {
		return nil, errors.New("JSON structure limit exceeded")
	}
	t, err := d.Token()
	if err != nil {
		return nil, errors.New("malformed JSON")
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := make(map[string]any)
			for d.More() {
				if len(obj) >= maxObjectFields {
					return nil, errors.New("JSON object field limit exceeded")
				}
				keyToken, err := d.Token()
				if err != nil {
					return nil, errors.New("malformed JSON object")
				}
				key, ok := keyToken.(string)
				if !ok || len(key) > maxIdentifierBytes {
					return nil, errors.New("invalid or oversized JSON key")
				}
				if _, exists := obj[key]; exists {
					return nil, errors.New("duplicate JSON key")
				}
				value, err := readValue(d, depth+1, budget)
				if err != nil {
					return nil, err
				}
				obj[key] = value
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, errors.New("malformed JSON object")
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for d.More() {
				if len(arr) >= MaxMessages {
					return nil, errors.New("JSON array item limit exceeded")
				}
				value, err := readValue(d, depth+1, budget)
				if err != nil {
					return nil, err
				}
				arr = append(arr, value)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, errors.New("malformed JSON array")
			}
			return arr, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	case string:
		if len(v) > MaxContentBytes {
			return nil, errors.New("JSON string limit exceeded")
		}
		return v, nil
	default:
		return v, nil
	}
}

// stringField 对已知字段使用严格类型约束：null、数字、数组均不能冒充字符串。
func stringField(obj map[string]any, key string, required bool, limit int) (string, error) {
	v, exists := obj[key]
	if !exists {
		if required {
			return "", fmt.Errorf("required field %s is missing", key)
		}
		return "", nil
	}
	s, ok := v.(string)
	if !ok || len(s) > limit || (required && strings.TrimSpace(s) == "") {
		return "", fmt.Errorf("field %s must be a nonempty bounded string when required", key)
	}
	return s, nil
}

// parseUserAgent 支持本项目显式定义的 messages[{role,content}] 封装，不声称兼容
// 任意模型供应商的多模态、工具调用或流式格式。顶层 agent_id、task_id 是可选声明。
func parseUserAgent(root map[string]any, base Event) ([]Event, error) {
	agentID, err := stringField(root, "agent_id", false, maxIdentifierBytes)
	if err != nil {
		return nil, err
	}
	taskID, err := stringField(root, "task_id", false, maxIdentifierBytes)
	if err != nil {
		return nil, err
	}
	messages, ok := root["messages"].([]any)
	if !ok || len(messages) == 0 || len(messages) > MaxMessages {
		return nil, errors.New("messages must be a nonempty bounded array")
	}
	events := make([]Event, 0, len(messages))
	for i, raw := range messages {
		message, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("each message must be an object")
		}
		role, err := stringField(message, "role", true, maxIdentifierBytes)
		if err != nil {
			return nil, err
		}
		content, err := stringField(message, "content", true, MaxContentBytes)
		if err != nil {
			return nil, err
		}
		event := base
		event.MessageIndex, event.Content = i, content
		event.Claims = Claims{AgentID: agentID, TaskID: taskID, Role: role}
		events = append(events, event)
	}
	return events, nil
}

// parseAgentAgent 定义独立的点对点 JSON 封装，不是 A2A 标准实现。
// 六个字段均为必填字符串；sender/recipient/task_id 均只是正文声明。
func parseAgentAgent(root map[string]any, base Event) ([]Event, error) {
	fields := []string{"message_id", "task_id", "sender", "recipient", "kind", "content"}
	values := make([]string, len(fields))
	for i, field := range fields {
		limit := maxIdentifierBytes
		if field == "content" {
			limit = MaxContentBytes
		}
		value, err := stringField(root, field, true, limit)
		if err != nil {
			return nil, err
		}
		values[i] = value
	}
	base.Content = values[5]
	base.Claims = Claims{MessageID: values[0], TaskID: values[1], Sender: values[2], Recipient: values[3], Kind: values[4]}
	return []Event{base}, nil
}

// validateEnvelope 固定本项目两类消息的字段集合。它不尝试兼容任意模型 API，
// 扩展新语义时应增加明确的解析契约，而不是让未知字段原样进入真实后端。
func validateEnvelope(root map[string]any, kind string) error {
	allowed := map[string]bool{"agent_id": true, "task_id": true, "messages": true}
	if kind == AgentAgentJSON {
		allowed = map[string]bool{"message_id": true, "task_id": true, "sender": true, "recipient": true, "kind": true, "content": true}
	}
	for field := range root {
		if !allowed[field] {
			return fmt.Errorf("semantic parser: field outside fixed envelope")
		}
	}
	if kind == UserAgentJSON {
		messages, _ := root["messages"].([]any)
		for _, value := range messages {
			if message, ok := value.(map[string]any); ok {
				for field := range message {
					if field != "role" && field != "content" {
						return fmt.Errorf("semantic parser: field outside fixed message")
					}
				}
			}
		}
	}
	return nil
}
