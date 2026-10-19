package semantic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// action-policy 约束已还原的工具动作，不靠工具的 readOnlyHint 等自我描述授予权限。
// 这里检查的是参数声明的 URL，不是实际网络出口，不能代替 Sender/后端的 SSRF 防护。
type actionRule struct {
	Action            string   `json:"action"`
	AllowedArguments  []string `json:"allowed_arguments"`
	RequiredArguments []string `json:"required_arguments,omitempty"`
	URLArguments      []string `json:"url_arguments,omitempty"`
	AllowedOrigins    []string `json:"allowed_origins,omitempty"`
	// 未指定的已允许参数按 string 检查；不接受未建模的嵌套对象/数组。
	ArgumentTypes map[string]string `json:"argument_types,omitempty"`
}
type actionPolicy struct {
	Rules []actionRule `json:"rules"`
}

func newActionPolicy(raw json.RawMessage) (Filter, error) {
	p := &actionPolicy{}
	if err := decodeArgs(raw, p); err != nil {
		return nil, err
	}
	if len(p.Rules) == 0 || len(p.Rules) > 128 {
		return nil, fmt.Errorf("action-policy requires 1..128 rules")
	}
	seen := map[string]bool{}
	for _, rule := range p.Rules {
		if !validIdentity(rule.Action) || seen[rule.Action] || len(rule.AllowedArguments) > 64 {
			return nil, fmt.Errorf("invalid action rule")
		}
		seen[rule.Action] = true
		allowed := map[string]bool{}
		for _, name := range rule.AllowedArguments {
			if !validIdentity(name) || allowed[name] {
				return nil, fmt.Errorf("invalid argument name")
			}
			allowed[name] = true
		}
		for _, subset := range [][]string{rule.RequiredArguments, rule.URLArguments} {
			members := map[string]bool{}
			for _, name := range subset {
				if !allowed[name] || members[name] {
					return nil, fmt.Errorf("argument rule references unknown/duplicate field")
				}
				members[name] = true
			}
		}
		for key, kind := range rule.ArgumentTypes {
			if !allowed[key] || kind != "string" && kind != "number" && kind != "integer" && kind != "boolean" {
				return nil, fmt.Errorf("invalid argument type rule")
			}
		}
		for _, key := range rule.URLArguments {
			if kind := rule.ArgumentTypes[key]; kind != "" && kind != "string" {
				return nil, fmt.Errorf("URL argument must be string")
			}
		}
		if len(rule.AllowedOrigins) > 64 || len(rule.URLArguments) > 0 && len(rule.AllowedOrigins) == 0 {
			return nil, fmt.Errorf("URL rule requires bounded explicit origins")
		}
		for _, origin := range rule.AllowedOrigins {
			value, err := strictOrigin(origin)
			if err != nil || value != origin {
				return nil, fmt.Errorf("origin must be canonical scheme://host[:port]")
			}
		}
	}
	return p, nil
}

func strictOrigin(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" || strings.ContainsAny(value, "\\\r\n\t ") {
		return "", fmt.Errorf("unsupported URL")
	}
	if strings.HasSuffix(u.Hostname(), ".") || strings.Contains(u.Host, "%") {
		return "", fmt.Errorf("ambiguous URL host")
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
}

func (p *actionPolicy) Check(ctx context.Context, view OperationView) CheckResult {
	for _, event := range view.Events() {
		if ctx.Err() != nil {
			return CheckResult{Status: Failed, Code: "cancelled"}
		}
		if event.Operation == nil {
			return CheckResult{Status: Deny, Code: "missing_action"}
		}
		var rule *actionRule
		for i := range p.Rules {
			if p.Rules[i].Action == event.Operation.Action {
				rule = &p.Rules[i]
				break
			}
		}
		if rule == nil {
			return CheckResult{Status: Deny, Code: "action_not_allowed"}
		}
		args := map[string]any{}
		if event.Operation.ArgumentsJSON != "" {
			var err error
			if args, err = parseObject([]byte(event.Operation.ArgumentsJSON)); err != nil {
				return CheckResult{Status: Failed, Code: "invalid_arguments"}
			}
		}
		for key := range args {
			if !contains(rule.AllowedArguments, key) {
				return CheckResult{Status: Deny, Code: "argument_not_allowed"}
			}
			kind := rule.ArgumentTypes[key]
			if kind == "" {
				kind = "string"
			}
			valid := false
			switch value := args[key].(type) {
			case string:
				valid = kind == "string"
			case bool:
				valid = kind == "boolean"
			case json.Number:
				valid = kind == "number"
				if kind == "integer" {
					_, err := rpcID(value)
					valid = err == nil
				}
			}
			if !valid {
				return CheckResult{Status: Deny, Code: "argument_type"}
			}
		}
		for _, key := range rule.RequiredArguments {
			if value, ok := args[key]; !ok || value == nil {
				return CheckResult{Status: Deny, Code: "argument_required"}
			}
		}
		for _, key := range rule.URLArguments {
			value, present := args[key]
			if !present {
				continue
			}
			text, ok := value.(string)
			if !ok {
				return CheckResult{Status: Deny, Code: "url_type"}
			}
			origin, err := strictOrigin(text)
			if err != nil || !contains(rule.AllowedOrigins, origin) {
				return CheckResult{Status: Deny, Code: "url_origin"}
			}
		}
	}
	return CheckResult{Status: Pass}
}
func contains(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}

// content-patterns 是可组合的内容风险启发式：RE2 正则匹配指定攻击/泄密模式。
// 它确实检查文本内容，但没有模型推理、任务理解或完备的提示注入检测能力。
// 规则由管理员给出；不会自动把误报结果写入画像或触发历史封禁。
type contentPatterns struct {
	DenyPatterns []string `json:"deny_patterns"`
	expressions  []*regexp.Regexp
}

func newContentPatterns(raw json.RawMessage) (Filter, error) {
	p := &contentPatterns{}
	if err := decodeArgs(raw, p); err != nil {
		return nil, err
	}
	if len(p.DenyPatterns) == 0 || len(p.DenyPatterns) > 32 {
		return nil, fmt.Errorf("requires 1..32 deny patterns")
	}
	for _, pattern := range p.DenyPatterns {
		if len(pattern) == 0 || len(pattern) > 1024 {
			return nil, fmt.Errorf("pattern length invalid")
		}
		expression, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid content pattern")
		}
		if expression.MatchString("") {
			return nil, fmt.Errorf("pattern matches empty text")
		}
		p.expressions = append(p.expressions, expression)
	}
	return p, nil
}
func (p *contentPatterns) Check(ctx context.Context, view OperationView) CheckResult {
	for _, event := range view.Events() {
		for _, expression := range p.expressions {
			if ctx.Err() != nil {
				return CheckResult{Status: Failed, Code: "cancelled"}
			}
			if expression.MatchString(event.Content) {
				return CheckResult{Status: Deny, Code: "content_pattern"}
			}
		}
	}
	return CheckResult{Status: Pass}
}
