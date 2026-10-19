package semantic

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"Threshold/server/security/semanticpipeline"
)

// ActivateExternal 在所有本地声明校验完成后连接算法服务。每一代 Runtime 独占
// 自己的客户端及配置，初始化失败不能替换正在服务的旧代。
func (m *Manager) ActivateExternal() error {
	if m == nil || m.externalConfig == nil || !m.externalConfig.Enabled {
		return nil
	}
	client, err := semanticpipeline.NewManager(*m.externalConfig)
	if err != nil {
		return fmt.Errorf("semantic external activation failed: %w", err)
	}
	m.external = client
	return nil
}

func (m *Manager) Close() error {
	if m == nil || m.external == nil {
		return nil
	}
	return m.external.Close()
}

// Process 保留原有基础准入，在进程外 Hook 链清洗之后重新解析、授权、检查。
// 外部服务不接收原始 HTTP，不能修改 Host、设备、工具名、角色或 RPC ID。
// 返回的 body 必须由 Adapter 实际编码发送，不能只把清洗结果用于日志或检查。
func (m *Manager) Process(ctx context.Context, in Input, expectedPeer string) ([]byte, []Event, error) {
	events, err := m.Evaluate(ctx, in, expectedPeer)
	if err != nil {
		return nil, nil, err
	}
	var selected *Spec
	if m != nil {
		for i := range m.parsers {
			s := &m.parsers[i]
			if s.AppID == in.AppID && s.Direction == in.Direction && matchesPath(s.PathPrefix, in.Path) {
				selected = s
				break
			}
		}
	}
	if selected == nil || selected.SemanticProfile == "" {
		return in.Body, events, nil
	}
	if m.external == nil {
		return nil, nil, fmt.Errorf("semantic external pipeline is not active")
	}
	root, err := parseObject(in.Body)
	if err != nil {
		return nil, nil, err
	}
	units, err := editableUnits(root, selected.Kind, in.Direction)
	if err != nil {
		return nil, nil, err
	}
	document := semanticpipeline.Document{Messages: make([]semanticpipeline.Message, len(units))}
	for i, unit := range units {
		document.Messages[i] = semanticpipeline.Message{ID: unit.id, Text: unit.value}
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, nil, err
	}
	output, err := m.external.Process(ctx, selected.SemanticProfile, semanticpipeline.Context{
		RequestID: in.ConnID, AppID: in.AppID, DeviceID: in.DeviceUUID, Path: in.Path,
		Direction: string(in.Direction), Protocol: selected.Kind,
	}, encoded)
	if err != nil {
		return nil, nil, err
	}
	// 客户端每轮 Transform 已校验消息 ID；这里再校验最终结果，避免边界依赖
	// 外部实现自律。只把已授权的文本槽位写回原文，不采用插件返回的整份协议。
	var updated semanticpipeline.Document
	if err := json.Unmarshal(output, &updated); err != nil || len(updated.Messages) != len(units) {
		return nil, nil, fmt.Errorf("semantic transform returned invalid document")
	}
	for i, unit := range units {
		if updated.Messages[i].ID != unit.id || len(updated.Messages[i].Text) > MaxContentBytes {
			return nil, nil, fmt.Errorf("semantic transform changed protected message layout")
		}
		unit.write(updated.Messages[i].Text)
	}
	body, err := json.Marshal(root)
	if err != nil || len(body) > selected.MaxBodyBytes {
		return nil, nil, fmt.Errorf("semantic transformed body exceeds budget")
	}
	in.Body = body
	events, err = m.Evaluate(ctx, in, expectedPeer)
	if err != nil {
		return nil, nil, fmt.Errorf("semantic transformed operation rejected: %w", err)
	}
	return body, events, nil
}

type editableUnit struct {
	id, value string
	write     func(string)
}

// editableUnits 是协议层对“允许清洗哪些语义内容”的显式声明。Transform 不能
// 增删消息、改角色或动作，只能修改现有内容/工具参数的字符串叶子。新协议必须
// 明确增加映射，绝不对整个 JSON 递归改写，否则 ID、主体和权限字段也会被污染。
func editableUnits(root map[string]any, kind string, direction Direction) ([]editableUnit, error) {
	units := []editableUnit{}
	var visit func(any, string)
	visit = func(value any, prefix string) {
		switch v := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				id := prefix + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
				if text, ok := v[key].(string); ok {
					k := key
					units = append(units, editableUnit{id, text, func(next string) { v[k] = next }})
				} else {
					visit(v[key], id)
				}
			}
		case []any:
			for i, item := range v {
				id := prefix + "/" + strconv.Itoa(i)
				if text, ok := item.(string); ok {
					index := i
					units = append(units, editableUnit{id, text, func(next string) { v[index] = next }})
				} else {
					visit(item, id)
				}
			}
		}
	}
	textSlot := func(object map[string]any, key, id string) {
		if text, ok := object[key].(string); ok {
			units = append(units, editableUnit{id, text, func(next string) { object[key] = next }})
		}
	}
	obj := func(v any) map[string]any { result, _ := v.(map[string]any); return result }
	parts := func(v any, prefix, key string) {
		items, _ := v.([]any)
		for i, item := range items {
			textSlot(obj(item), key, fmt.Sprintf("%s/%d/%s", prefix, i, key))
		}
	}
	switch kind {
	case UserAgentJSON:
		parts(root["messages"], "/messages", "content")
	case AgentAgentJSON:
		textSlot(root, "content", "/content")
	case MCPToolsJSON:
		if direction == Request {
			visit(obj(root["params"])["arguments"], "/params/arguments")
		} else {
			result := obj(root["result"])
			parts(result["content"], "/result/content", "text")
			visit(result["structuredContent"], "/result/structuredContent")
			textSlot(obj(root["error"]), "message", "/error/message")
		}
	case A2ATextJSON:
		if direction == Request {
			parts(obj(obj(root["params"])["message"])["parts"], "/params/message/parts", "text")
		} else {
			parts(obj(root["result"])["parts"], "/result/parts", "text")
			textSlot(obj(root["error"]), "message", "/error/message")
		}
	default:
		return nil, fmt.Errorf("semantic transform has no protocol mapping")
	}
	if len(units) > MaxMessages {
		return nil, fmt.Errorf("semantic transform has too many content units")
	}
	return units, nil
}
