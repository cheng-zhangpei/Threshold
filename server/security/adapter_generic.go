package security

import (
	"Threshold/server/security/upstream"
	"fmt"
	"io"
	"net"
	"time"
)

// ============================================================
// Generic Adapter（非 HTTP 协议，原样转发）
// 不做 Payload 解析，不做字段过滤，不做 Header 注入
// 安全靠设备认证（mTLS + 指纹）和网络隔离（子网 + 防火墙）
// ============================================================

type GenericAdapter struct {
	router *upstream.Router
	pool   *upstream.Pool
}

func NewGenericAdapter(router *upstream.Router, pool *upstream.Pool) *GenericAdapter {
	return &GenericAdapter{router: router, pool: pool}
}

func (a *GenericAdapter) Name() string { return "generic" }

// Generic adapter 作为兜底，Detect 始终返回 true
func (a *GenericAdapter) Detect(payload []byte) bool { return true }

// Handle 原样转发
// 流程：ResolveByTarget → pool.Get → write → read → return
func (a *GenericAdapter) Handle(req *ForwardRequest) *ForwardResponse {
	app, err := a.router.ResolveByTarget(req.Target)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("resolve target: %w", err)}
	}

	conn, err := a.pool.Get(app.Backend)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("pool get: %w", err)}
	}

	if _, err := conn.Write(req.RawPayload); err != nil {
		conn.Close()
		return &ForwardResponse{Err: fmt.Errorf("write: %w", err)}
	}

	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := io.ReadAll(io.LimitReader(conn, 10<<20+1))
	if err != nil && len(resp) == 0 {
		conn.Close()
		return &ForwardResponse{Err: fmt.Errorf("read: %w", err)}
	}

	a.pool.Put(app.Backend, conn)

	return &ForwardResponse{Payload: resp}
}
