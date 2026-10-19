package semantic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// DefaultRegistry 每次创建独立注册表，不使用可被请求修改的全局可变注册表。
// 第一版只提供可解释的规则，不用关键词黑名单假装解决提示注入。
func DefaultRegistry() *Registry {
	r := NewRegistry()
	_ = r.Register("message-policy", newMessagePolicy)
	_ = r.Register("required-claims", newRequiredClaims)
	_ = r.Register("action-policy", newActionPolicy)
	_ = r.Register("content-patterns", newContentPatterns)
	return r
}

type messagePolicy struct {
	MaxContentBytes int      `json:"max_content_bytes"`
	AllowedKinds    []string `json:"allowed_kinds"`
}

func newMessagePolicy(raw json.RawMessage) (Filter, error) {
	p := &messagePolicy{MaxContentBytes: 16384, AllowedKinds: []string{"message", "reply"}}
	if err := decodeArgs(raw, p); err != nil {
		return nil, err
	}
	if p.MaxContentBytes < 1 || p.MaxContentBytes > 16384 || len(p.AllowedKinds) == 0 || len(p.AllowedKinds) > 2 {
		return nil, fmt.Errorf("invalid message policy budget")
	}
	seen := map[string]bool{}
	for _, kind := range p.AllowedKinds {
		if (kind != "message" && kind != "reply") || seen[kind] {
			return nil, fmt.Errorf("invalid message kind")
		}
		seen[kind] = true
	}
	return p, nil
}
func (p *messagePolicy) Check(ctx context.Context, view OperationView) CheckResult {
	for _, e := range view.Events() {
		if ctx.Err() != nil {
			return CheckResult{Status: Failed, Code: "cancelled"}
		}
		if len(e.Content) > p.MaxContentBytes {
			return CheckResult{Status: Deny, Code: "content_budget"}
		}
		if e.ParserKind == AgentAgentJSON {
			allowed := false
			for _, kind := range p.AllowedKinds {
				if kind == e.Claims.Kind {
					allowed = true
					break
				}
			}
			if !allowed {
				return CheckResult{Status: Deny, Code: "message_kind"}
			}
		}
	}
	return CheckResult{Status: Pass}
}

type requiredClaims struct {
	Fields []string `json:"fields"`
}

func newRequiredClaims(raw json.RawMessage) (Filter, error) {
	p := &requiredClaims{}
	if err := decodeArgs(raw, p); err != nil {
		return nil, err
	}
	if len(p.Fields) == 0 || len(p.Fields) > 3 {
		return nil, fmt.Errorf("requires 1..3 claim fields")
	}
	seen := map[string]bool{}
	for _, field := range p.Fields {
		if (field != "task_id" && field != "message_id" && field != "agent_id") || seen[field] {
			return nil, fmt.Errorf("unsupported or duplicate required field")
		}
		seen[field] = true
	}
	return p, nil
}
func (p *requiredClaims) Check(ctx context.Context, view OperationView) CheckResult {
	for _, e := range view.Events() {
		if ctx.Err() != nil {
			return CheckResult{Status: Failed, Code: "cancelled"}
		}
		for _, field := range p.Fields {
			value := ""
			switch field {
			case "task_id":
				value = e.Claims.TaskID
			case "message_id":
				value = e.Claims.MessageID
			case "agent_id":
				value = e.Claims.AgentID
			}
			if strings.TrimSpace(value) == "" {
				return CheckResult{Status: Deny, Code: "required_claim_missing"}
			}
		}
	}
	return CheckResult{Status: Pass}
}
