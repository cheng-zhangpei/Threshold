package security

import (
	"Threshold/server/security/upstream"
	"context"
	"fmt"
	"time"
)

type GenericAdapter struct {
	router   *upstream.Router
	sender   *Sender
	executor *EffectExecutor
}

func NewGenericAdapter(router *upstream.Router, pools *upstream.PoolManager) *GenericAdapter {
	return &GenericAdapter{router: router, sender: NewSender(pools)}
}

func (a *GenericAdapter) withSender(sender *Sender) *GenericAdapter {
	a.sender = sender
	return a
}

// withExecutor 使不透明转发复用公共效果边界，但不伪造尚未解析的业务操作。
func (a *GenericAdapter) withExecutor(executor *EffectExecutor) *GenericAdapter {
	a.executor = executor
	return a
}

func (a *GenericAdapter) Name() string { return "generic" }

func (a *GenericAdapter) Detect(payload []byte) bool { return true }

// Handle 非 HTTP 协议的原样转发
//
// 连接复用策略: 不复用。
// 原因: 非 HTTP 协议（Redis RESP, MySQL, 自定义 RPC）的服务端在发送完整响应后
// 可能关闭连接或进入新状态。在不解析应用层协议的前提下，
// 无法安全判断「响应已完整且连接可复用」。
// 每次请求新建连接是最安全的选择。
//
// 安全保证: 不做 Payload 解析、不做字段过滤、不做 Header 注入。
// 非 HTTP 协议的安全靠设备认证（mTLS + 指纹）和网络隔离（子网 + 防火墙）保证。
func (a *GenericAdapter) Handle(req *ForwardRequest) *ForwardResponse {
	app, err := a.router.ResolveByTarget(req.Target)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("resolve target: %w", err)}
	}
	// Generic 无法确定路径与业务边界；受保护 App 不能通过换成未知协议跳过检查。
	if a.executor != nil && a.executor.semantics.RequiresApp(app.ID) {
		return &ForwardResponse{Err: fmt.Errorf("semantic parser requires complete messages for app %q", app.ID)}
	}

	response, err := a.executor.Execute(context.Background(), nil, func() ([]byte, error) {
		return a.sender.RoundTripOpaque(app.ID, req.RawPayload, 10*time.Second)
	})
	if err != nil {
		return &ForwardResponse{Err: err}
	}
	return &ForwardResponse{Payload: response}
}
