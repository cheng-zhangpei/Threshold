package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/upstream"
	"fmt"
)

// ============================================================
// 核心数据结构
// ============================================================

// ForwardRequest 转发请求（从 handle 传入，贯穿整个 Runtime）
type ForwardRequest struct {
	ConnID     string // 连接 ID
	DeviceUUID string // 设备 UUID
	Target     string // 原始目标地址（来自握手包）
	RawPayload []byte // 帧的 Payload（原始数据）
}

// ForwardResponse 转发响应（返回给 handle）
type ForwardResponse struct {
	Payload []byte // 响应 Payload
	Err     error  // 错误（非 nil 时表示转发失败）
}

// ParsedHTTP 解析后的 HTTP 请求（仅 HTTP 协议时有值）
type ParsedHTTP struct {
	Method  string
	Path    string
	Host    string
	Headers map[string]string
	Body    []byte
	Raw     []byte // 原始字节（用于无法解析时回退）
}

// ResolvedUpstream 路由解析结果
type ResolvedUpstream struct {
	AppID   string // 应用 ID（如 "app-a"）
	Backend string // 后端地址（如 "10.0.1.10:8080"）
}

// ScrubResult 字段过滤结果
type ScrubResult struct {
	StripHeaders []string // 要删除的请求头
	StripCookies []string // 要删除的 Cookie
}

// ============================================================
// Runtime 接口
// ============================================================

// Runtime 定义安全运行时的处理接口
// 所有实现必须是无状态的，不做任何持久化
type Runtime interface {
	Process(req *ForwardRequest) *ForwardResponse
}

// ============================================================
// Adapter 接口（协议适配器）
// ============================================================

// Adapter 协议适配器接口
type Adapter interface {
	// Name 适配器名称
	Name() string

	// Detect 检测 Payload 是否属于本协议
	Detect(payload []byte) bool

	// Handle 处理请求并返回响应
	Handle(req *ForwardRequest) *ForwardResponse
}

// ============================================================
// 默认实现
// ============================================================

type defaultRuntime struct {
	adapters []Adapter
	fallback Adapter // 兜底适配器（GenericAdapter）
}

type RuntimeConfig struct {
	Upstream *upstream.UpstreamConfig // 1.1 + 1.2
	Identity *identity.Config        // 2.1
	Authz    *authz.AuthzConfig      // 2.2
	Filter   *filter.FilterConfig    // 3.1 + 3.2
}

// NewRuntime 创建安全运行时实例。
// 各子模块的配置校验在各自的 New 函数中完成，错误向上传播。
func NewRuntime(cfg RuntimeConfig) (Runtime, error) {
	upstreamRouter, err := upstream.NewRouter(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("upstream router: %w", err)
	}

	upstreamPool := upstream.NewPool(cfg.Upstream)
	identityInjector := identity.NewInjector(cfg.Identity)
	crossAppAuthz := authz.NewWhitelist(cfg.Authz)
	fieldScrubber := filter.NewScrubber(cfg.Filter)

	httpAdapter := NewHTTPAdapter(upstreamRouter, upstreamPool, identityInjector, crossAppAuthz, fieldScrubber)
	genericAdapter := NewGenericAdapter(upstreamRouter, upstreamPool)

	return &defaultRuntime{
		adapters: []Adapter{httpAdapter},
		fallback: genericAdapter,
	}, nil
}

func (r *defaultRuntime) Process(req *ForwardRequest) *ForwardResponse {
	// 协议检测：按优先级遍历 adapters
	for _, adapter := range r.adapters {
		if adapter.Detect(req.RawPayload) {
			return adapter.Handle(req)
		}
	}

	// 没有匹配的适配器，走兜底
	return r.fallback.Handle(req)
}
