package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"fmt"
	"net"
	"reflect"
	"sync"
	"time"
)

type ForwardRequest struct {
	ConnID     string
	DeviceUUID string
	Target     string
	RawPayload []byte
}

type ForwardResponse struct {
	Payload []byte
	Err     error
	// SemanticEvents 仅包含已配置解析器还原的事实；消息内角色与身份仍是不可信声明。
	SemanticEvents []semantic.Event
}

// StreamRequest contains only connection-level facts established before any
// application bytes are forwarded. Stream V1 must not interpret an arbitrary
// transport chunk as an application request.
type StreamRequest struct {
	ConnID     string
	DeviceUUID string
	Target     string
}

// StreamPlan is immutable for the lifetime of one Stream V1 connection.
type StreamPlan struct {
	Target string
	AppID  string
}

type ParsedHTTP struct {
	Method  string
	Path    string
	RawURI  string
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

type StreamPlanner interface {
	PlanStream(req *StreamRequest) (*StreamPlan, error)
}

// StreamDialer opens a dedicated Stream V1 connection through the same
// Sender and App-scoped dialing policy used by request/response Adapters.
type StreamDialer interface {
	DialStream(appID, target string, timeout time.Duration) (net.Conn, error)
}

// SidecarAware exposes deployment metadata used by RuntimePlugin bindings.
type SidecarAware interface {
	Sidecars() []sidecar.Status
}

// RuntimePluginAware exposes only non-secret activation metadata for
// configured out-of-process Runtime plugins.
// 真正参与请求决策的通用插件。它实现了完整的 RuntimePlugin gRPC 协议：GetInfo → Configure → GetStatus → Decide → Commit → Abort。每个请求在 adapter_http.go 里会
//
//	被发给匹配的 plugin 做允许/拒绝决策
type RuntimePluginAware interface {
	RuntimePlugins() []runtimeplugin.Status
}

// Adapter 这里标注清晰，Adapter是用于解析原始字节流的协议的，我没有偶多个Adapter适用于不同的协议
type Adapter interface {
	Name() string
	Detect(payload []byte) bool
	Handle(req *ForwardRequest) *ForwardResponse
}

type defaultRuntime struct {
	mu               sync.RWMutex
	reloadMu         sync.Mutex
	users            *sync.WaitGroup
	retiring         sync.WaitGroup
	closed           bool
	cfg              RuntimeConfig
	adapters         []Adapter
	fallback         Adapter
	upstreamRouter   *upstream.Router
	poolManager      *upstream.PoolManager
	crossAppAuthz    *authz.Whitelist
	fieldScrubber    *filter.Scrubber
	identityInjector *identity.Injector
	sidecarPipeline  *sidecar.Pipeline
	runtimePlugins   *runtimeplugin.Manager
	semantics        *semantic.Manager
	sender           *Sender
	gate             func(string) error
}

// SetPolicyGate installs the cluster freshness/registration gate without
// changing the concrete Runtime's optional interfaces. The callback runs
// outside r.mu because it may materialize a newer Runtime generation.
func (r *defaultRuntime) SetPolicyGate(gate func(string) error) {
	r.mu.Lock()
	r.gate = gate
	r.mu.Unlock()
}

type RuntimeConfig struct {
	Upstream        *upstream.UpstreamConfig
	PoolManager     *upstream.PoolManagerConfig
	Identity        *identity.Config
	Authz           *authz.AuthzConfig
	Filter          *filter.FilterConfig
	Sidecars        *sidecar.Config
	RuntimePlugins  *runtimeplugin.Config
	SemanticParsers *semantic.Config
}

type runtimeComponents struct {
	adapters         []Adapter
	fallback         Adapter
	upstreamRouter   *upstream.Router
	poolManager      *upstream.PoolManager
	crossAppAuthz    *authz.Whitelist
	fieldScrubber    *filter.Scrubber
	identityInjector *identity.Injector
	sidecarPipeline  *sidecar.Pipeline
	runtimePlugins   *runtimeplugin.Manager
	semantics        *semantic.Manager
	sender           *Sender
}

func NewRuntime(cfg RuntimeConfig) (Runtime, error) {
	cfg = cloneRuntimeConfig(cfg)
	components, err := buildRuntimeComponents(cfg)
	if err != nil {
		return nil, err
	}
	return &defaultRuntime{
		users:            new(sync.WaitGroup),
		cfg:              cfg,
		adapters:         components.adapters,
		fallback:         components.fallback,
		upstreamRouter:   components.upstreamRouter,
		poolManager:      components.poolManager,
		crossAppAuthz:    components.crossAppAuthz,
		fieldScrubber:    components.fieldScrubber,
		identityInjector: components.identityInjector,
		sidecarPipeline:  components.sidecarPipeline,
		runtimePlugins:   components.runtimePlugins,
		semantics:        components.semantics,
		sender:           components.sender,
	}, nil
}

func buildRuntimeComponents(cfg RuntimeConfig) (*runtimeComponents, error) {
	var appIDs []string
	if cfg.Upstream != nil {
		for _, app := range cfg.Upstream.Apps {
			appIDs = append(appIDs, app.ID)
		}
	}
	// 先验证并构建纯本地解析器，再激活外部插件，避免无效声明留下外部副作用。
	semanticParsers, err := semantic.NewManager(semanticConfig(cfg.SemanticParsers), appIDs)
	if err != nil {
		return nil, fmt.Errorf("semantic parsers: %w", err)
	}
	if err := upstream.ValidateConfig(cfg.Upstream); err != nil {
		return nil, fmt.Errorf("upstream config: %w", err)
	}
	if err := authz.ValidateAuthzConfig(cfg.Authz); err != nil {
		return nil, fmt.Errorf("authz config: %w", err)
	}
	if err := filter.ValidateFilterConfig(cfg.Filter); err != nil {
		return nil, fmt.Errorf("filter config: %w", err)
	}
	if err := sidecar.ValidateConfig(cfg.Sidecars); err != nil {
		return nil, fmt.Errorf("sidecar pipeline config: %w", err)
	}

	upstreamRouter, err := upstream.NewRouter(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("upstream router: %w", err)
	}
	poolManager := upstream.NewPoolManager(cfg.PoolManager, cfg.Upstream)
	identityInjector := identity.NewInjector(cfg.Identity)
	crossAppAuthz := authz.NewWhitelist(cfg.Authz)
	fieldScrubber := filter.NewScrubber(cfg.Filter)
	sidecarPipeline, err := sidecar.NewPipeline(cfg.Sidecars)
	if err != nil {
		return nil, fmt.Errorf("sidecar pipeline: %w", err)
	}
	// Sidecar Pipeline owns deployment facts (endpoint/TLS/timeout). The plugin
	// manager owns only the versioned Runtime contract and its active gRPC
	// client. Binding before activation prevents SAGE or another Runtime from
	// silently bypassing the configured sidecar lifecycle boundary.
	boundPlugins, err := runtimeplugin.BindSidecars(cfg.RuntimePlugins, sidecarPipeline)
	if err != nil {
		return nil, fmt.Errorf("runtime plugin sidecars: %w", err)
	}
	runtimePlugins, err := runtimeplugin.NewManager(boundPlugins, appIDs)
	if err != nil {
		return nil, fmt.Errorf("runtime plugins: %w", err)
	}
	if err := semanticParsers.ActivateExternal(); err != nil {
		_ = runtimePlugins.Close()
		poolManager.Close()
		return nil, err
	}
	tokenManager := authz.NewTokenManager(authzSecret(cfg.Authz))
	sender := NewSender(poolManager)
	// 各协议共用同一操作执行器，避免接入模式或 Adapter 各维护一套插件事务。
	// Stream V1 目前只有连接计划；增量解析器还原操作后再接入此执行器。
	executor := &EffectExecutor{plugins: runtimePlugins, semantics: semanticParsers}
	httpAdapter := NewHTTPAdapter(upstreamRouter, poolManager, identityInjector, crossAppAuthz, fieldScrubber, tokenManager).
		withSender(sender).
		withExecutor(executor)
	genericAdapter := NewGenericAdapter(upstreamRouter, poolManager).withSender(sender).withExecutor(executor)

	return &runtimeComponents{
		adapters:         []Adapter{&AgentAdapter{http: httpAdapter, semantics: semanticParsers}, httpAdapter},
		fallback:         genericAdapter,
		upstreamRouter:   upstreamRouter,
		poolManager:      poolManager,
		crossAppAuthz:    crossAppAuthz,
		fieldScrubber:    fieldScrubber,
		identityInjector: identityInjector,
		sidecarPipeline:  sidecarPipeline,
		runtimePlugins:   runtimePlugins,
		semantics:        semanticParsers,
		sender:           sender,
	}, nil
}

func authzSecret(cfg *authz.AuthzConfig) string {
	if cfg == nil {
		return ""
	}
	return cfg.TokenSecret
}

func (r *defaultRuntime) Process(req *ForwardRequest) *ForwardResponse {
	// 必须在读取 DeviceUUID 及调用集群策略门之前检查，避免畸形调用触发 panic。
	if req == nil {
		return &ForwardResponse{Err: fmt.Errorf("forward request is nil")}
	}
	r.mu.RLock()
	gate := r.gate
	r.mu.RUnlock()
	if gate != nil {
		if err := gate(req.DeviceUUID); err != nil {
			return &ForwardResponse{Err: err}
		}
	}
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return &ForwardResponse{Err: fmt.Errorf("security runtime is closed")}
	}
	// 在同一个读锁内固定本次操作的 Adapter 及其资源。Reload 发布新代后，
	// 当前请求仍用旧代过滤响应；最后一个引用退出前不会关闭旧连接池。
	adapters, fallback, users := r.adapters, r.fallback, r.users
	if users != nil {
		users.Add(1)
		defer users.Done()
	}
	r.mu.RUnlock()
	// 这里会遍历adapter列表一个合适的adapter将数据丢出去（按照协议进行路由）
	for _, adapter := range adapters {
		if adapter.Detect(req.RawPayload) {
			return adapter.Handle(req)
		}
	}
	return fallback.Handle(req)
}

func (r *defaultRuntime) PlanStream(req *StreamRequest) (*StreamPlan, error) {
	if req == nil {
		return nil, fmt.Errorf("stream request is nil")
	}
	r.mu.RLock()
	gate := r.gate
	r.mu.RUnlock()
	if gate != nil {
		if err := gate(req.DeviceUUID); err != nil {
			return nil, err
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, fmt.Errorf("security runtime is closed")
	}
	if req == nil {
		return nil, fmt.Errorf("stream request is nil")
	}
	if req.Target == "" {
		return nil, fmt.Errorf("stream target is empty")
	}
	app, err := r.upstreamRouter.ResolveByTarget(req.Target)
	if err != nil {
		return nil, fmt.Errorf("stream route: %w", err)
	}
	// 没有增量消息解析器时，Stream 不能绕过该 App 显式配置的语义检查。
	// 路径在连接阶段不可见，因此保守拒绝整个受保护 App 的不透明连接。
	if r.semantics.RequiresApp(app.ID) {
		return nil, fmt.Errorf("semantic parser requires complete messages; Stream V1 is not supported for app %q", app.ID)
	}
	return &StreamPlan{Target: req.Target, AppID: app.ID}, nil
}

func (r *defaultRuntime) DialStream(appID, target string, timeout time.Duration) (net.Conn, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, fmt.Errorf("security runtime is closed")
	}
	// PlanStream 与 DialStream 之间可能发布新配置；必须在实际拨号使用的同一代
	// 配置下复核，不能拿旧计划绕过刚刚开启的语义保护。
	if r.semantics.RequiresApp(appID) {
		return nil, fmt.Errorf("semantic parser requires complete messages; Stream V1 is not supported for app %q", appID)
	}
	if r.sender == nil {
		return nil, fmt.Errorf("security runtime sender is unavailable")
	}
	return r.sender.OpenStream(appID, target, timeout)
}

func (r *defaultRuntime) Sidecars() []sidecar.Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.sidecarPipeline == nil {
		return nil
	}
	return r.sidecarPipeline.Snapshot()
}

func (r *defaultRuntime) RuntimePlugins() []runtimeplugin.Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.runtimePlugins == nil {
		return nil
	}
	return r.runtimePlugins.Snapshot()
}

// Reload builds and validates a complete replacement before publishing any
// part of it. Requests see either the old generation or the new generation.
func (r *defaultRuntime) Reload(update RuntimeConfig) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	// 最多保留一代正在排空的资源。连续发布会受背压，但正常请求不持此锁。
	r.retiring.Wait()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return fmt.Errorf("security runtime is closed")
	}
	merged := mergeRuntimeConfig(r.cfg, update)
	// 外部插件可能在 Configure 时覆盖服务端状态，不假设它支持多代并存。
	// 此类发布保留排空后切换的行为；普通路由更新不必等待旧请求。
	exclusive := externalGeneration(r.cfg) || externalGeneration(merged)
	if exclusive && r.users != nil {
		r.users.Wait()
	}
	if !exclusive {
		r.mu.Unlock()
	}
	components, err := buildRuntimeComponents(merged)
	if !exclusive {
		r.mu.Lock()
	}
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("security runtime reload: %w", err)
	}
	oldPoolManager := r.poolManager
	oldRuntimePlugins := r.runtimePlugins
	oldSemantics := r.semantics
	oldUsers := r.users
	r.users = new(sync.WaitGroup)
	r.cfg = merged
	r.adapters = components.adapters
	r.fallback = components.fallback
	r.upstreamRouter = components.upstreamRouter
	r.poolManager = components.poolManager
	r.crossAppAuthz = components.crossAppAuthz
	r.fieldScrubber = components.fieldScrubber
	r.identityInjector = components.identityInjector
	r.sidecarPipeline = components.sidecarPipeline
	r.runtimePlugins = components.runtimePlugins
	r.semantics = components.semantics
	r.sender = components.sender
	r.mu.Unlock()
	r.retiring.Add(1)
	go func() {
		defer r.retiring.Done()
		if oldUsers != nil {
			oldUsers.Wait()
		}
		_ = oldSemantics.Close()
		if oldPoolManager != nil {
			oldPoolManager.Close()
		}
		if oldRuntimePlugins != nil && oldRuntimePlugins != components.runtimePlugins {
			_ = oldRuntimePlugins.Close()
		}
	}()
	return nil
}

func externalGeneration(cfg RuntimeConfig) bool {
	return cfg.RuntimePlugins != nil && len(cfg.RuntimePlugins.Plugins) != 0 ||
		cfg.SemanticParsers != nil && cfg.SemanticParsers.ExternalPlugins != nil
}

func changedUpstreamApps(previous, next *upstream.UpstreamConfig) []string {
	previousByID := make(map[string]upstream.AppConfig)
	nextByID := make(map[string]upstream.AppConfig)
	if previous != nil {
		for _, app := range previous.Apps {
			previousByID[app.ID] = app
		}
	}
	if next != nil {
		for _, app := range next.Apps {
			nextByID[app.ID] = app
		}
	}
	changed := make([]string, 0)
	for id, nextApp := range nextByID {
		if previousApp, exists := previousByID[id]; !exists || !reflect.DeepEqual(previousApp, nextApp) {
			changed = append(changed, id)
		}
	}
	for id := range previousByID {
		if _, exists := nextByID[id]; !exists {
			changed = append(changed, id)
		}
	}
	return changed
}

func (r *defaultRuntime) Close() error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	poolManager := r.poolManager
	runtimePlugins := r.runtimePlugins
	semantics := r.semantics
	r.mu.Unlock()
	if r.users != nil {
		r.users.Wait()
	}
	r.retiring.Wait()
	_ = semantics.Close()
	if poolManager != nil {
		poolManager.Close()
	}
	if runtimePlugins != nil {
		return runtimePlugins.Close()
	}
	return nil
}

func mergeRuntimeConfig(current, update RuntimeConfig) RuntimeConfig {
	merged := cloneRuntimeConfig(current)
	clonedUpdate := cloneRuntimeConfig(update)
	if update.Upstream != nil {
		merged.Upstream = clonedUpdate.Upstream
	}
	if update.PoolManager != nil {
		merged.PoolManager = clonedUpdate.PoolManager
	}
	if update.Identity != nil {
		merged.Identity = clonedUpdate.Identity
	}
	if update.Authz != nil {
		merged.Authz = clonedUpdate.Authz
	}
	if update.Filter != nil {
		merged.Filter = clonedUpdate.Filter
	}
	if update.Sidecars != nil {
		merged.Sidecars = clonedUpdate.Sidecars
	}
	if update.RuntimePlugins != nil {
		merged.RuntimePlugins = clonedUpdate.RuntimePlugins
	}
	if update.SemanticParsers != nil {
		merged.SemanticParsers = clonedUpdate.SemanticParsers
	}
	return merged
}

func cloneRuntimeConfig(cfg RuntimeConfig) RuntimeConfig {
	cloned := RuntimeConfig{}
	if cfg.SemanticParsers != nil {
		value := semantic.CloneConfig(*cfg.SemanticParsers)
		cloned.SemanticParsers = &value
	}
	if cfg.Upstream != nil {
		value := upstream.UpstreamConfig{Apps: make([]upstream.AppConfig, len(cfg.Upstream.Apps))}
		for i, app := range cfg.Upstream.Apps {
			value.Apps[i] = app
			value.Apps[i].Domains = append([]string(nil), app.Domains...)
			value.Apps[i].Paths = append([]string(nil), app.Paths...)
			value.Apps[i].Backends = append([]string(nil), app.Backends...)
			if app.Pool != nil {
				pool := *app.Pool
				value.Apps[i].Pool = &pool
			}
		}
		cloned.Upstream = &value
	}
	if cfg.PoolManager != nil {
		value := upstream.PoolManagerConfig{Apps: append([]upstream.AppPoolConfig(nil), cfg.PoolManager.Apps...)}
		cloned.PoolManager = &value
	}
	if cfg.Identity != nil {
		value := *cfg.Identity
		cloned.Identity = &value
	}
	if cfg.Authz != nil {
		value := *cfg.Authz
		value.Whitelist = make([]authz.CrossAppRule, len(cfg.Authz.Whitelist))
		for i, rule := range cfg.Authz.Whitelist {
			value.Whitelist[i] = rule
			value.Whitelist[i].Paths = append([]string(nil), rule.Paths...)
		}
		cloned.Authz = &value
	}
	if cfg.Filter != nil {
		value := filter.FilterConfig{Apps: make([]filter.AppFilterConfig, len(cfg.Filter.Apps))}
		for i, app := range cfg.Filter.Apps {
			value.Apps[i] = app
			value.Apps[i].StripHeaders = append([]string(nil), app.StripHeaders...)
			value.Apps[i].StripCookies = append([]string(nil), app.StripCookies...)
		}
		cloned.Filter = &value
	}
	if cfg.Sidecars != nil {
		value := *cfg.Sidecars
		value.Sidecars = append([]sidecar.Spec(nil), cfg.Sidecars.Sidecars...)
		cloned.Sidecars = &value
	}
	if cfg.RuntimePlugins != nil {
		value := *cfg.RuntimePlugins
		value.Plugins = make([]runtimeplugin.Spec, len(cfg.RuntimePlugins.Plugins))
		for index, plugin := range cfg.RuntimePlugins.Plugins {
			value.Plugins[index] = plugin
			value.Plugins[index].Operations = make([]runtimeplugin.OperationSpec, len(plugin.Operations))
			for operationIndex, operation := range plugin.Operations {
				value.Plugins[index].Operations[operationIndex] = operation
				value.Plugins[index].Operations[operationIndex].Params = make(map[string]string, len(operation.Params))
				for key, selector := range operation.Params {
					value.Plugins[index].Operations[operationIndex].Params[key] = selector
				}
			}
		}
		cloned.RuntimePlugins = &value
	}
	return cloned
}

func semanticConfig(cfg *semantic.Config) semantic.Config {
	if cfg == nil {
		return semantic.Config{}
	}
	return *cfg
}
