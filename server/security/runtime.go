package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
	"fmt"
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

// SidecarAware exposes registered extension metadata without making a sidecar
// part of the current forwarding path. It is the stable hand-off point for the
// later PreCommit/Commit/Abort execution integration.
type SidecarAware interface {
	Sidecars() []sidecar.Status
}

// SAGEDomainAware exposes immutable bindings and supports testing the
// request-to-declared-action bridge before gRPC enforcement is enabled.
type SAGEDomainAware interface {
	SAGEDomains() []sagedomain.Status
	ResolveSAGEAction(req sagedomain.Request) (sagedomain.Match, error)
}

type Adapter interface {
	Name() string
	Detect(payload []byte) bool
	Handle(req *ForwardRequest) *ForwardResponse
}

type defaultRuntime struct {
	mu               sync.RWMutex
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
	sageDomains      *sagedomain.Resolver
	sageEnforcer     sagedomain.Enforcer
}

type RuntimeConfig struct {
	Upstream     *upstream.UpstreamConfig
	PoolManager  *upstream.PoolManagerConfig
	Identity     *identity.Config
	Authz        *authz.AuthzConfig
	Filter       *filter.FilterConfig
	Sidecars     *sidecar.Config
	SAGEDomains  *sagedomain.Config
	SAGEEnforcer sagedomain.Enforcer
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
	sageDomains      *sagedomain.Resolver
	sageEnforcer     sagedomain.Enforcer
}

func NewRuntime(cfg RuntimeConfig) (Runtime, error) {
	cfg = cloneRuntimeConfig(cfg)
	components, err := buildRuntimeComponents(cfg)
	if err != nil {
		return nil, err
	}
	return &defaultRuntime{
		cfg:              cfg,
		adapters:         components.adapters,
		fallback:         components.fallback,
		upstreamRouter:   components.upstreamRouter,
		poolManager:      components.poolManager,
		crossAppAuthz:    components.crossAppAuthz,
		fieldScrubber:    components.fieldScrubber,
		identityInjector: components.identityInjector,
		sidecarPipeline:  components.sidecarPipeline,
		sageDomains:      components.sageDomains,
		sageEnforcer:     components.sageEnforcer,
	}, nil
}

func buildRuntimeComponents(cfg RuntimeConfig) (*runtimeComponents, error) {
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
	registeredSidecars := make([]string, 0)
	for _, registered := range sidecarPipeline.Snapshot() {
		if registered.Enabled {
			registeredSidecars = append(registeredSidecars, registered.Name)
		}
	}
	appIDs := make([]string, 0)
	if cfg.Upstream != nil {
		for _, app := range cfg.Upstream.Apps {
			appIDs = append(appIDs, app.ID)
		}
	}
	sageDomains, err := sagedomain.NewResolver(cfg.SAGEDomains, registeredSidecars, appIDs)
	if err != nil {
		return nil, fmt.Errorf("sage domains: %w", err)
	}
	sageEnforcer := cfg.SAGEEnforcer
	if sageEnforcer == nil {
		endpoints := make(map[string]string)
		timeouts := make(map[string]time.Duration)
		for _, registered := range sidecarPipeline.Snapshot() {
			if registered.Enabled {
				endpoints[registered.Name] = registered.Endpoint
				timeouts[registered.Name] = time.Duration(registered.TimeoutMS) * time.Millisecond
			}
		}
		sageEnforcer, err = sagedomain.NewGRPCEnforcer(cfg.SAGEDomains, endpoints, timeouts, nil)
		if err != nil {
			return nil, fmt.Errorf("SAGE enforcer: %w", err)
		}
	}
	readyDomains := make([]string, 0)
	if cfg.SAGEDomains != nil && cfg.SAGEDomains.Enabled {
		for _, domain := range cfg.SAGEDomains.Domains {
			if domain.Enabled {
				readyDomains = append(readyDomains, domain.ID)
			}
		}
	}
	sageDomains.MarkReady(readyDomains)
	tokenManager := authz.NewTokenManager(authzSecret(cfg.Authz))
	httpAdapter := NewHTTPAdapter(upstreamRouter, poolManager, identityInjector, crossAppAuthz, fieldScrubber, tokenManager).WithSAGE(sageDomains, sageEnforcer)
	genericAdapter := NewGenericAdapter(upstreamRouter, poolManager)

	return &runtimeComponents{
		adapters:         []Adapter{httpAdapter},
		fallback:         genericAdapter,
		upstreamRouter:   upstreamRouter,
		poolManager:      poolManager,
		crossAppAuthz:    crossAppAuthz,
		fieldScrubber:    fieldScrubber,
		identityInjector: identityInjector,
		sidecarPipeline:  sidecarPipeline,
		sageDomains:      sageDomains,
		sageEnforcer:     sageEnforcer,
	}, nil
}

func authzSecret(cfg *authz.AuthzConfig) string {
	if cfg == nil {
		return ""
	}
	return cfg.TokenSecret
}

func (r *defaultRuntime) Process(req *ForwardRequest) *ForwardResponse {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return &ForwardResponse{Err: fmt.Errorf("security runtime is closed")}
	}
	if req == nil {
		return &ForwardResponse{Err: fmt.Errorf("forward request is nil")}
	}
	for _, adapter := range r.adapters {
		if adapter.Detect(req.RawPayload) {
			return adapter.Handle(req)
		}
	}
	return r.fallback.Handle(req)
}

func (r *defaultRuntime) PlanStream(req *StreamRequest) (*StreamPlan, error) {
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
	return &StreamPlan{Target: req.Target, AppID: app.ID}, nil
}

func (r *defaultRuntime) Sidecars() []sidecar.Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.sidecarPipeline == nil {
		return nil
	}
	return r.sidecarPipeline.Snapshot()
}

func (r *defaultRuntime) SAGEDomains() []sagedomain.Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.sageDomains == nil {
		return nil
	}
	return r.sageDomains.Snapshot()
}

func (r *defaultRuntime) ResolveSAGEAction(req sagedomain.Request) (sagedomain.Match, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return sagedomain.Match{}, fmt.Errorf("security runtime is closed")
	}
	return r.sageDomains.Resolve(req)
}

// Reload builds and validates a complete replacement before publishing any
// part of it. Requests see either the old generation or the new generation.
func (r *defaultRuntime) Reload(update RuntimeConfig) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return fmt.Errorf("security runtime is closed")
	}
	merged := mergeRuntimeConfig(r.cfg, update)
	components, err := buildRuntimeComponents(merged)
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("security runtime reload: %w", err)
	}
	// A routing generation change invalidates the formal binding unless the
	// operator supplies a SAGE-domain generation in the same atomic reload.
	if update.Upstream != nil && update.SAGEDomains == nil {
		components.sageDomains.MarkAppsStale(changedUpstreamApps(r.cfg.Upstream, merged.Upstream),
			"Threshold topology changed without a replacement SAGE domain generation")
	}
	oldPoolManager := r.poolManager
	oldSAGEEnforcer := r.sageEnforcer
	r.cfg = merged
	r.adapters = components.adapters
	r.fallback = components.fallback
	r.upstreamRouter = components.upstreamRouter
	r.poolManager = components.poolManager
	r.crossAppAuthz = components.crossAppAuthz
	r.fieldScrubber = components.fieldScrubber
	r.identityInjector = components.identityInjector
	r.sidecarPipeline = components.sidecarPipeline
	r.sageDomains = components.sageDomains
	r.sageEnforcer = components.sageEnforcer
	r.mu.Unlock()
	if oldPoolManager != nil {
		oldPoolManager.Close()
	}
	if oldSAGEEnforcer != nil && !sameSAGEEnforcer(oldSAGEEnforcer, components.sageEnforcer) {
		_ = oldSAGEEnforcer.Close()
	}
	return nil
}

func sameSAGEEnforcer(left, right sagedomain.Enforcer) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	leftValue, rightValue := reflect.ValueOf(left), reflect.ValueOf(right)
	if leftValue.Type() != rightValue.Type() || !leftValue.Type().Comparable() {
		return false
	}
	return leftValue.Interface() == rightValue.Interface()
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
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	poolManager := r.poolManager
	sageEnforcer := r.sageEnforcer
	r.mu.Unlock()
	if poolManager != nil {
		poolManager.Close()
	}
	if sageEnforcer != nil {
		return sageEnforcer.Close()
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
	if update.SAGEDomains != nil {
		merged.SAGEDomains = clonedUpdate.SAGEDomains
	}
	if update.SAGEEnforcer != nil {
		merged.SAGEEnforcer = update.SAGEEnforcer
	}
	return merged
}

func cloneRuntimeConfig(cfg RuntimeConfig) RuntimeConfig {
	cloned := RuntimeConfig{SAGEEnforcer: cfg.SAGEEnforcer}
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
	if cfg.SAGEDomains != nil {
		value := *cfg.SAGEDomains
		value.Domains = make([]sagedomain.DomainSpec, len(cfg.SAGEDomains.Domains))
		for index, domain := range cfg.SAGEDomains.Domains {
			value.Domains[index] = domain
			value.Domains[index].Invocations = make([]sagedomain.InvocationSpec, len(domain.Invocations))
			for invocationIndex, invocation := range domain.Invocations {
				value.Domains[index].Invocations[invocationIndex] = invocation
				value.Domains[index].Invocations[invocationIndex].Params = make(map[string]string, len(invocation.Params))
				for key, selector := range invocation.Params {
					value.Domains[index].Invocations[invocationIndex].Params[key] = selector
				}
			}
		}
		cloned.SAGEDomains = &value
	}
	return cloned
}
