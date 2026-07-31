package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/upstream"
	"fmt"
)

type ForwardRequest struct {
	ConnID     string
	DeviceUUID string
	Target     string // 可信：来自握手包的原始目标地址
	RawPayload []byte
}

type ForwardResponse struct {
	Payload []byte
	Err     error
}

type ParsedHTTP struct {
	Method  string
	Path    string // 规范化后的路径（path.Clean）
	RawURI  string // 保留 query string: /api/vms?status=running
	Host    string
	Headers map[string]string
	Body    []byte
	Raw     []byte
}

type ResolvedUpstream struct {
	AppID   string
	Backend string
}

type ScrubResult struct {
	StripHeaders []string
	StripCookies []string
}

type Runtime interface {
	Process(req *ForwardRequest) *ForwardResponse
	Reload(cfg RuntimeConfig) error
}

type Adapter interface {
	Name() string
	Detect(payload []byte) bool
	Handle(req *ForwardRequest) *ForwardResponse
}

type defaultRuntime struct {
	adapters         []Adapter
	fallback         Adapter
	upstreamRouter   *upstream.Router
	poolManager      *upstream.PoolManager
	crossAppAuthz    *authz.Whitelist
	fieldScrubber    *filter.Scrubber
	identityInjector *identity.Injector
}

type RuntimeConfig struct {
	Upstream    *upstream.UpstreamConfig
	PoolManager *upstream.PoolManagerConfig
	Identity    *identity.Config
	Authz       *authz.AuthzConfig
	Filter      *filter.FilterConfig
}

func NewRuntime(cfg RuntimeConfig) (Runtime, error) {
	upstreamRouter, err := upstream.NewRouter(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("upstream router: %w", err)
	}

	poolManager := upstream.NewPoolManager(cfg.PoolManager, cfg.Upstream)

	identityInjector := identity.NewInjector(cfg.Identity)
	crossAppAuthz := authz.NewWhitelist(cfg.Authz)
	fieldScrubber := filter.NewScrubber(cfg.Filter)
	tokenManager := authz.NewTokenManager(cfg.Authz.TokenSecret)

	httpAdapter := NewHTTPAdapter(upstreamRouter, poolManager, identityInjector, crossAppAuthz, fieldScrubber, tokenManager)
	genericAdapter := NewGenericAdapter(upstreamRouter, poolManager)

	return &defaultRuntime{
		adapters:         []Adapter{httpAdapter},
		fallback:         genericAdapter,
		upstreamRouter:   upstreamRouter,
		poolManager:      poolManager,
		crossAppAuthz:    crossAppAuthz,
		fieldScrubber:    fieldScrubber,
		identityInjector: identityInjector,
	}, nil
}

func (r *defaultRuntime) Process(req *ForwardRequest) *ForwardResponse {
	for _, adapter := range r.adapters {
		if adapter.Detect(req.RawPayload) {
			return adapter.Handle(req)
		}
	}
	return r.fallback.Handle(req)
}

// Reload 统一热加载入口，依次 reload 各子模块
// 任一模块校验失败则全部回滚（各模块内部已实现原子性）
func (r *defaultRuntime) Reload(cfg RuntimeConfig) error {
	if cfg.Upstream != nil {
		if err := r.upstreamRouter.Reload(cfg.Upstream); err != nil {
			return fmt.Errorf("upstream reload: %w", err)
		}
		if r.poolManager != nil {
			if err := r.poolManager.Reload(cfg.PoolManager, cfg.Upstream); err != nil {
				return fmt.Errorf("pool reload: %w", err)
			}
		}
	}
	if cfg.Authz != nil {
		if err := r.crossAppAuthz.Reload(cfg.Authz); err != nil {
			return fmt.Errorf("authz reload: %w", err)
		}
	}
	if cfg.Filter != nil {
		if err := r.fieldScrubber.Reload(cfg.Filter); err != nil {
			return fmt.Errorf("filter reload: %w", err)
		}
	}
	if cfg.Identity != nil {
		r.identityInjector.Reload(cfg.Identity)
	}
	return nil
}
