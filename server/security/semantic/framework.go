package semantic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// Profile 把多个校验方法组合为一套策略。选择由 Spec.Profile 决定，不信任消息自行
// 指定的 profile。default 为保留名，不允许配置覆盖其固定基础保障。
type Profile struct {
	Name      string       `yaml:"name" json:"name"`
	TimeoutMS int          `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
	Filters   []FilterSpec `yaml:"filters" json:"filters"`
}

type FilterSpec struct {
	Name string         `yaml:"name" json:"name"`
	Args map[string]any `yaml:"args,omitempty" json:"args,omitempty"`
}

type Status string

const (
	Pass          Status = "pass"
	Deny          Status = "deny"
	NotApplicable Status = "not_applicable"
	Failed        Status = "error"
)

// CheckResult 应只返回稳定原因码；框架限制长度和字符，但插件作者仍须避免
// 把秘密编码到原因码里，字符白名单本身不能证明输出没有敏感信息。
// Pass 仅代表本插件通过，绝不能覆盖其他插件的 Deny/Error。
type CheckResult struct {
	Status Status
	Code   string
}

// OperationView 不暴露可变的原始请求。Events 每次返回深拷贝，插件对副本的修改
// 不会影响后续插件或真正发送的正文。插件实例必须支持并发，不能保存本次请求状态。
type OperationView struct {
	input  Input
	events []Event
}

func (v OperationView) Context() Input  { in := v.input; in.Body = nil; return in }
func (v OperationView) Events() []Event { return copyEvents(v.events) }

type Filter interface {
	Check(context.Context, OperationView) CheckResult
}
type FilterFactory func(json.RawMessage) (Filter, error)

// Registry 只负责构造可用实现，不参与业务授权。注册时拒绝重名；框架构造时复制
// 工厂表，运行中的 profile 不会受后续注册影响。不是 Go 动态库装载器。
type Registry struct {
	mu        sync.RWMutex
	factories map[string]FilterFactory
}

func NewRegistry() *Registry { return &Registry{factories: map[string]FilterFactory{}} }
func (r *Registry) Register(name string, factory FilterFactory) error {
	if r == nil || !validIdentity(name) || factory == nil {
		return fmt.Errorf("semantic framework: invalid registration")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.factories == nil {
		r.factories = map[string]FilterFactory{}
	}
	if _, exists := r.factories[name]; exists {
		return fmt.Errorf("semantic framework: duplicate registration")
	}
	r.factories[name] = factory
	return nil
}
func (r *Registry) snapshot() map[string]FilterFactory {
	result := map[string]FilterFactory{}
	if r != nil {
		r.mu.RLock()
		defer r.mu.RUnlock()
		for k, v := range r.factories {
			result[k] = v
		}
	}
	return result
}

type configuredFilter struct {
	name   string
	filter Filter
}
type Framework struct {
	name    string
	timeout time.Duration
	filters []configuredFilter
}

// 默认基础预算刻意小于通用 JSON 解析上限。它不是恶意内容分类器：只限制单条
// 消息大小及 A-A 可表达的消息类别，复杂执行/委托需显式配置和后续专门授权。
func defaultProfile() Profile {
	return Profile{Name: "default", TimeoutMS: 100, Filters: []FilterSpec{{Name: "message-policy", Args: map[string]any{
		"max_content_bytes": 16384, "allowed_kinds": []string{"message", "reply"},
	}}}}
}

func buildFramework(p Profile, registry map[string]FilterFactory) (*Framework, error) {
	if !validIdentity(p.Name) || len(p.Filters) == 0 || len(p.Filters) > 16 {
		return nil, fmt.Errorf("semantic framework: invalid profile or filter count")
	}
	if p.TimeoutMS == 0 {
		p.TimeoutMS = 100
	}
	if p.TimeoutMS < 1 || p.TimeoutMS > 2000 {
		return nil, fmt.Errorf("semantic framework: timeout must be 1..2000 ms")
	}
	f := &Framework{name: p.Name, timeout: time.Duration(p.TimeoutMS) * time.Millisecond}
	seen := map[string]bool{}
	for _, spec := range p.Filters {
		if !validIdentity(spec.Name) {
			return nil, fmt.Errorf("semantic framework: invalid filter name")
		}
		factory, ok := registry[spec.Name]
		if !ok || seen[spec.Name] {
			return nil, fmt.Errorf("semantic framework: unknown or duplicate filter %q", spec.Name)
		}
		seen[spec.Name] = true
		args, err := json.Marshal(spec.Args)
		if err != nil || len(args) > 16384 {
			return nil, fmt.Errorf("semantic framework: invalid filter arguments")
		}
		filter, err := constructFilter(factory, args)
		if err != nil || filter == nil {
			return nil, fmt.Errorf("semantic framework: invalid filter %q configuration", spec.Name)
		}
		f.filters = append(f.filters, configuredFilter{name: spec.Name, filter: filter})
	}
	return f, nil
}

func constructFilter(factory FilterFactory, args json.RawMessage) (filter Filter, err error) {
	defer func() {
		if recover() != nil {
			filter = nil
			err = fmt.Errorf("filter factory panic")
		}
	}()
	return factory(args)
}

func (m *Manager) configureFrameworks(profiles []Profile, registry *Registry) error {
	if len(profiles) > 64 {
		return fmt.Errorf("semantic framework: too many profiles")
	}
	factories := registry.snapshot()
	// 默认策略的实现必须由可信内核提供，不能被开发者同名注册覆盖。
	defaults, err := buildFramework(defaultProfile(), DefaultRegistry().snapshot())
	if err != nil {
		return err
	}
	m.frameworks = map[string]*Framework{"default": defaults}
	for _, p := range profiles {
		if _, exists := m.frameworks[p.Name]; exists {
			return fmt.Errorf("semantic framework: duplicate or reserved profile name")
		}
		f, err := buildFramework(p, factories)
		if err != nil {
			return err
		}
		m.frameworks[p.Name] = f
	}
	for _, spec := range m.parsers {
		if spec.Profile == "" {
			continue
		}
		if m.identities == nil {
			return fmt.Errorf("semantic framework: profile requires enabled identity policy")
		}
		if _, exists := m.frameworks[spec.Profile]; !exists {
			return fmt.Errorf("semantic framework: unknown profile %q", spec.Profile)
		}
	}
	return nil
}

// Check 在 Authorize 之后调用。自定义策略是默认基础策略的追加，而非替代，避免
// 配了一个总是 Pass 的插件就关闭身份、消息类别或资源保障。
// 未开启身份且未指定 profile 的旧配置保持仅解析，不隐式升级/冒充安全校验模式。
func (m *Manager) Check(ctx context.Context, in Input, events []Event) error {
	if m == nil || !m.enabled {
		return nil
	}
	var selected *Spec
	for i := range m.parsers {
		s := &m.parsers[i]
		if s.AppID == in.AppID && s.Direction == in.Direction && matchesPath(s.PathPrefix, in.Path) {
			selected = s
			break
		}
	}
	if selected == nil {
		return nil
	}
	if m.identities == nil {
		return nil
	}
	if len(events) == 0 {
		return fmt.Errorf("semantic framework: missing authorized events")
	}
	for _, e := range events {
		if e.Identity == nil || e.Claims.Trusted {
			return fmt.Errorf("semantic framework: invalid identity boundary")
		}
	}
	if ctx == nil {
		return fmt.Errorf("semantic framework: missing context")
	}
	profile := selected.Profile
	if profile == "" {
		profile = "default"
	}
	f := m.frameworks[profile]
	if f == nil {
		return fmt.Errorf("semantic framework: profile missing")
	}
	// 整次默认检查与追加检查共享同一截止时间，而不是每个插件各领一份预算。
	checkCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	view := OperationView{input: in, events: copyEvents(events)}
	if err := m.frameworks["default"].run(checkCtx, view); err != nil {
		return err
	}
	if profile != "default" {
		return f.run(checkCtx, view)
	}
	return nil
}

// Evaluate 是数据面唯一推荐入口，固定 Parse→Authorize→Check 的顺序。
// 单独的 Check/Authorize 用于内部组合与测试；Event.Identity 非空本身不是认证凭据，
// 不能把来自调用方的 Event 直接交给 Check 就声称完成身份认证。
func (m *Manager) Evaluate(ctx context.Context, in Input, expectedPeer string) ([]Event, error) {
	events, err := m.Parse(in)
	if err != nil {
		return nil, fmt.Errorf("semantic parser %s denied: %w", in.Direction, err)
	}
	events, err = m.Authorize(in, events, expectedPeer)
	if err != nil {
		return nil, fmt.Errorf("semantic parser identity denied: %w", err)
	}
	if err = m.Check(ctx, in, events); err != nil {
		return nil, err
	}
	return events, nil
}

func (f *Framework) run(ctx context.Context, view OperationView) error {
	passed := false
	for _, plugin := range f.filters {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("semantic framework: check deadline or cancellation")
		}
		result := invokeFilter(ctx, plugin.filter, view)
		if ctx.Err() != nil {
			return fmt.Errorf("semantic framework: check deadline or cancellation")
		}
		switch result.Status {
		case Pass:
			passed = true
		case NotApplicable:
		case Deny, Failed:
			return fmt.Errorf("semantic framework: filter %q rejected (%s)", plugin.name, safeCode(result.Code))
		default:
			return fmt.Errorf("semantic framework: filter %q returned invalid status", plugin.name)
		}
	}
	if !passed {
		return fmt.Errorf("semantic framework: no applicable check")
	}
	return nil
}

// 不用 goroutine 包住任意插件“伪造超时”：Go 无法杀死该 goroutine，会留下泄漏。
// 进程内插件须协作检查 ctx；不可信或可能永久阻塞的算法应留在有 RPC 截止时间的
// 外部服务。本方法捕获 panic，但不承诺强制抢占任意 Go 代码。
func invokeFilter(ctx context.Context, f Filter, view OperationView) (result CheckResult) {
	defer func() {
		if recover() != nil {
			result = CheckResult{Status: Failed, Code: "plugin_panic"}
		}
	}()
	return f.Check(ctx, view)
}
func safeCode(code string) string {
	if len(code) == 0 || len(code) > 64 {
		return "check_failed"
	}
	for _, r := range code {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "check_failed"
		}
	}
	return code
}
func copyEvents(events []Event) []Event {
	out := append([]Event(nil), events...)
	for i := range out {
		if out[i].Identity != nil {
			value := *out[i].Identity
			out[i].Identity = &value
		}
		if out[i].Operation != nil {
			value := *out[i].Operation
			out[i].Operation = &value
		}
	}
	return out
}

// 参数先通过 JSON 严格解码，未知拼写不能被静默忽略而造成管理员以为策略生效。
func decodeArgs(raw json.RawMessage, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(target)
}

func cloneProfiles(profiles []Profile) []Profile {
	out := append([]Profile(nil), profiles...)
	for i := range out {
		out[i].Filters = append([]FilterSpec(nil), out[i].Filters...)
		for j := range out[i].Filters {
			// 配置参数必须可 JSON 编码；非法参数仍留给构造验证拒绝，不静默丢弃。
			raw, err := json.Marshal(out[i].Filters[j].Args)
			if err == nil && out[i].Filters[j].Args != nil {
				var args map[string]any
				decoder := json.NewDecoder(bytes.NewReader(raw))
				decoder.UseNumber() // 自定义算法可能携带大整数参数，不能经 float64 克隆丢精度。
				if decoder.Decode(&args) == nil {
					out[i].Filters[j].Args = args
				}
			}
		}
	}
	return out
}
