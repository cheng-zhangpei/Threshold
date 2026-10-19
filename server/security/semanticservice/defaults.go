// Package semanticservice 提供可在独立服务中执行的确定性语义内容处理。
// 本包不接触身份、工具名、路由或授权，不把关键词检测宣称为完整的提示注入防护。
package semanticservice

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Message 是由可信适配层选出的文本叶子；ID 仅用于回填定位，不是授权证据。
type Message struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Document 不承载工具名、主体身份及目的地，避免清洗算法改写控制面。
type Document struct {
	Messages []Message `json:"messages"`
}

// Finding 只包含稳定原因码；日志和远端响应都不会回显匹配内容或配置正则。
type Finding struct {
	Code string `json:"code"`
}

// Config 的模式使用 Go RE2 正则。自定义脱敏规则追加到默认规则；拒绝规则仅显式配置。
type Config struct {
	RedactPatterns []string `json:"redact_patterns"`
	DenyPatterns   []string `json:"deny_patterns"`
}

// Engine 构造后只读，可供多个 RPC 并发调用。零值不应使用，请调用 NewEngine。
type Engine struct{ redact, deny, suspicious []*regexp.Regexp }

// NewEngine 预编译规则并限制配置规模。错误不包含原始模式，以免配置中的敏感字面量泄漏。
func NewEngine(config Config) (*Engine, error) {
	if len(config.RedactPatterns) > 128 || len(config.DenyPatterns) > 128 {
		return nil, fmt.Errorf("pattern count exceeds limit")
	}
	e := &Engine{}
	defaults := []string{
		`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`,
		`(?i)\bbearer[ \t]+[A-Z0-9._~+/\-]+=*`,
		`(?i)\b(?:api[_-]?key|access[_-]?token|password|secret)[ \t]*[=:][ \t]*(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;"']+)`,
	}
	compile := func(patterns []string) ([]*regexp.Regexp, error) {
		var out []*regexp.Regexp
		for i, p := range patterns {
			if len(p) == 0 || len(p) > 4096 {
				return nil, fmt.Errorf("invalid pattern length at index %d", i)
			}
			r, err := regexp.Compile(p)
			if err != nil || r.MatchString("") {
				return nil, fmt.Errorf("invalid or empty-matching pattern at index %d", i)
			}
			out = append(out, r)
		}
		return out, nil
	}
	var err error
	e.redact, err = compile(append(defaults, config.RedactPatterns...))
	if err != nil {
		return nil, err
	}
	e.deny, err = compile(config.DenyPatterns)
	if err != nil {
		return nil, err
	}
	// 这些启发式只报告待复核线索，不自动拒绝引用、研究材料或合法外发任务。
	e.suspicious, _ = compile([]string{`(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|忽略.{0,12}(?:指令|任务)`, `(?i)(?:upload|send|exfiltrate).{0,80}(?:secret|credentials|private)|(?:上传|外传|发送).{0,40}(?:密钥|凭据|内部资料)`})
	return e, nil
}

func matches(document Document, patterns []*regexp.Regexp) bool {
	for _, m := range document.Messages {
		for _, r := range patterns {
			if r.MatchString(m.Text) {
				return true
			}
		}
	}
	return false
}

// Analyze 不修改文档，结果按固定顺序去重。命中敏感内容并不代表主体没有披露权限。
func (e *Engine) Analyze(document Document) []Finding {
	var result []Finding
	if matches(document, e.redact) {
		result = append(result, Finding{Code: "sensitive_content"})
	}
	if matches(document, e.deny) {
		result = append(result, Finding{Code: "denied_pattern"})
	}
	if matches(document, e.suspicious) {
		result = append(result, Finding{Code: "suspicious_instruction"})
	}
	return result
}

// Transform 仅复制并改写文本，保持消息数量、顺序及 ID；调用方输入不会被原地修改。
// 所有规则在原文上匹配，再合并重叠区间，避免前一条替换破坏后一条匹配而留下敏感尾部。
// 脱敏是不可逆、有损的最小示例；服务部署方应根据业务配置规则并在转换后再次 Validate。
func (e *Engine) Transform(document Document) (Document, []Finding) {
	out := Document{}
	if document.Messages != nil {
		out.Messages = append([]Message{}, document.Messages...)
	}
	changed := false
	for i, message := range out.Messages {
		var spans [][]int
		for _, r := range e.redact {
			for _, span := range r.FindAllStringIndex(message.Text, -1) {
				if span[0] != span[1] {
					spans = append(spans, span)
				}
			}
		}
		if len(spans) == 0 {
			continue
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
		merged := spans[:1]
		for _, span := range spans[1:] {
			last := merged[len(merged)-1]
			if span[0] <= last[1] {
				if span[1] > last[1] {
					last[1] = span[1]
				}
			} else {
				merged = append(merged, span)
			}
		}
		var b strings.Builder
		cursor := 0
		for _, span := range merged {
			b.WriteString(message.Text[cursor:span[0]])
			b.WriteString("[REDACTED]")
			cursor = span[1]
		}
		b.WriteString(message.Text[cursor:])
		out.Messages[i].Text = b.String()
		changed = true
	}
	if changed {
		return out, []Finding{{Code: "content_redacted"}}
	}
	return out, nil
}

// Validate 独立扫描实际输出，不信任 Analyze 或 Transform 的历史声明。
// 非空结果表示显式拒绝规则命中或敏感模式残留；空结果仅代表这些规则通过，并非安全证明。
func (e *Engine) Validate(document Document) []Finding {
	var result []Finding
	if matches(document, e.deny) {
		result = append(result, Finding{Code: "denied_pattern"})
	}
	if matches(document, e.redact) {
		result = append(result, Finding{Code: "sensitive_content_remaining"})
	}
	return result
}
