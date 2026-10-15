package security

import (
	"fmt"
	"mime"

	"Threshold/server/security/semantic"
)

// AgentAdapter 是独立的业务协议入口，优先于普通 HTTP Adapter 选择显式绑定的
// Agent 消息。HTTP 只是本轮的承载协议，不靠正文关键字猜测业务类型。
// 身份、消息结构和插件时序仍交统一执行器，发送仍用同一个 Sender，避免按 Mode
// 或按 Agent 类型复制一条容易漏校验的旁路。未来其他承载协议应先还原完整消息。
type AgentAdapter struct {
	http      *HTTPAdapter
	semantics *semantic.Manager
}

func (a *AgentAdapter) Name() string { return "agent" }

func (a *AgentAdapter) Detect(payload []byte) bool {
	if DetectProtocol(payload) != ProtocolHTTP {
		return false
	}
	parsed, err := parseHTTP(payload)
	if err != nil {
		return false
	} // 普通 HTTP 入口会返回解析错误，而非透传损坏消息。
	app, err := a.http.router.Resolve(parsed.Host, parsed.Path)
	return err == nil && (a.matches(app.ID, parsed.Path) || a.semantics.RequiresIdentity(app.ID))
}

func (a *AgentAdapter) matches(app, path string) bool {
	return a.semantics.Matches(semantic.Input{AppID: app, Path: path, Direction: semantic.Request}) ||
		a.semantics.Matches(semantic.Input{AppID: app, Path: path, Direction: semantic.Response})
}

func (a *AgentAdapter) Handle(req *ForwardRequest) *ForwardResponse {
	if req == nil {
		return &ForwardResponse{Err: fmt.Errorf("semantic parser: nil Agent request")}
	}
	// 复用 HTTP 的路由、跨应用校验、字段清洗和响应编码；agent=true 只是允许进入
	// 已绑定作用域，绝不绕过这些固定安全检查。身份检查发生在 EffectExecutor 内。
	return a.http.handle(req, true)
}

// validateAgentHTTP 只验证承载边界。没有声明类型时兼容既有 JSON 调用；显式声明
// 其他类型则拒绝，不能用 multipart/SSE 等格式绕过本轮完整 JSON 消息约束。
func validateAgentHTTP(parsed *ParsedHTTP) error {
	if value := parsed.Headers["Content-Type"]; value != "" {
		kind, _, err := mime.ParseMediaType(value)
		if err != nil || kind != "application/json" {
			return fmt.Errorf("semantic parser: Agent endpoint requires JSON content type")
		}
	}
	return nil
}
