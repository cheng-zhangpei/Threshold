package security

import (
	"Threshold/server/security/upstream"
	"fmt"
	"io"
	"net"
	"time"
)

type GenericAdapter struct {
	router *upstream.Router
	pools  *upstream.PoolManager
}

func NewGenericAdapter(router *upstream.Router, pools *upstream.PoolManager) *GenericAdapter {
	return &GenericAdapter{router: router, pools: pools}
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

	conn, _, err := a.pools.Get(app.ID)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("pool get: %w", err)}
	}

	if _, err := conn.Write(req.RawPayload); err != nil {
		conn.Close()
		return &ForwardResponse{Err: fmt.Errorf("write: %w", err)}
	}

	// half-close 写端
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := io.ReadAll(io.LimitReader(conn, 10<<20+1))
	if err != nil && len(resp) == 0 {
		conn.Close()
		return &ForwardResponse{Err: fmt.Errorf("read: %w", err)}
	}

	// 不复用连接，直接关闭（见函数注释）
	conn.Close()

	return &ForwardResponse{Payload: resp}
}
