// Package sagedomain binds trusted Threshold routing facts to action
// identities already declared in a SAGE manifest. It does not define or infer
// reads, writes, labels, or tool effects.
package sagedomain

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

type State string

const (
	StateConfigured State = "CONFIGURED"
	StateReady      State = "READY"
	StateStale      State = "STALE"
)

type CommitMode string

const (
	// CommitModeTaintFirst durably commits the conservative SAGE post-state
	// before the protected backend effect. This is the default safe path.
	CommitModeTaintFirst CommitMode = "taint_first"
	// CommitModeEffectFirstLegacy retains the original experiment path so its
	// post-effect commit failure can be measured explicitly.
	CommitModeEffectFirstLegacy CommitMode = "effect_first_legacy"
)

type Outcome string

const (
	OutcomeBypass    Outcome = "BYPASS"
	OutcomeMatched   Outcome = "MATCHED"
	OutcomeUnmodeled Outcome = "UNMODELED_OPERATION"
	OutcomeStale     Outcome = "DOMAIN_STALE"
)

type Config struct {
	Enabled bool         `yaml:"enabled"`
	Domains []DomainSpec `yaml:"domains"`
}

type DomainSpec struct {
	ID            string           `yaml:"id"`
	Enabled       bool             `yaml:"enabled"`
	Sidecar       string           `yaml:"sidecar"`
	Manifest      string           `yaml:"manifest"`
	DomainVersion string           `yaml:"domain_version"`
	CommitMode    CommitMode       `yaml:"commit_mode"`
	Scope         ScopeSpec        `yaml:"scope"`
	Invocations   []InvocationSpec `yaml:"invocations"`
}

type ScopeSpec struct {
	AppID      string `yaml:"app_id"`
	PathPrefix string `yaml:"path_prefix"`
}

// InvocationSpec identifies one action already present in the referenced SAGE
// manifest. Params contains selectors such as body.channel or path.ticket_id.
type InvocationSpec struct {
	Method string            `yaml:"method"`
	Path   string            `yaml:"path"`
	Agent  string            `yaml:"agent"`
	Tool   string            `yaml:"tool"`
	Params map[string]string `yaml:"params"`
}

type Request struct {
	AppID  string
	Method string
	Path   string
	Body   []byte
}

type Match struct {
	Outcome       Outcome
	DomainID      string
	DomainVersion string
	CommitMode    CommitMode
	Sidecar       string
	Manifest      string
	Agent         string
	Tool          string
	Params        map[string]any
	Reason        string
}

type Status struct {
	ID            string `json:"id"`
	State         State  `json:"state"`
	AppID         string `json:"app_id"`
	PathPrefix    string `json:"path_prefix"`
	Sidecar       string `json:"sidecar"`
	Manifest      string `json:"manifest"`
	DomainVersion string `json:"domain_version"`
	Reason        string `json:"reason,omitempty"`
}

type compiledInvocation struct {
	spec     InvocationSpec
	segments []pathSegment
}

type pathSegment struct {
	literal string
	param   string
}

type domain struct {
	spec        DomainSpec
	pathPrefix  string
	state       State
	stateReason string
	invocations []compiledInvocation
}

type Resolver struct {
	enabled bool
	domains []domain
}

// NewResolver validates bindings against facts already trusted by Threshold.
func NewResolver(cfg *Config, registeredSidecars []string, appIDs []string) (*Resolver, error) {
	if cfg == nil || !cfg.Enabled {
		return &Resolver{}, nil
	}
	sidecars := stringSet(registeredSidecars)
	apps := stringSet(appIDs)
	result := &Resolver{enabled: true}
	// Several Threshold-local bindings may intentionally point to one logical
	// SAGE domain. They must share the same runtime generation and protocol.
	logicalDomains := map[string]string{}
	seenInvocationKeys := map[string]string{}
	for index, spec := range cfg.Domains {
		if !spec.Enabled {
			continue
		}
		if strings.TrimSpace(spec.ID) == "" {
			return nil, fmt.Errorf("sage domain[%d]: id is required", index)
		}
		if _, exists := sidecars[spec.Sidecar]; !exists {
			return nil, fmt.Errorf("sage domain %q: sidecar %q is not registered and enabled", spec.ID, spec.Sidecar)
		}
		if strings.TrimSpace(spec.Manifest) == "" || strings.TrimSpace(spec.DomainVersion) == "" {
			return nil, fmt.Errorf("sage domain %q: manifest and domain_version are required", spec.ID)
		}
		if spec.CommitMode == "" {
			spec.CommitMode = CommitModeTaintFirst
		}
		if spec.CommitMode != CommitModeTaintFirst && spec.CommitMode != CommitModeEffectFirstLegacy {
			return nil, fmt.Errorf("sage domain %q: unsupported commit_mode %q", spec.ID, spec.CommitMode)
		}
		signature := strings.Join([]string{spec.Sidecar, spec.Manifest, spec.DomainVersion, string(spec.CommitMode)}, "\x00")
		if existing, exists := logicalDomains[spec.ID]; exists && existing != signature {
			return nil, fmt.Errorf("sage logical domain %q has inconsistent sidecar, manifest, generation, or commit mode across bindings", spec.ID)
		}
		logicalDomains[spec.ID] = signature
		if _, exists := apps[spec.Scope.AppID]; !exists {
			return nil, fmt.Errorf("sage domain %q: app_id %q is not a configured Threshold app", spec.ID, spec.Scope.AppID)
		}
		prefix, err := normalizeAbsolutePath(spec.Scope.PathPrefix)
		if err != nil {
			return nil, fmt.Errorf("sage domain %q: path_prefix: %w", spec.ID, err)
		}
		if len(spec.Invocations) == 0 {
			return nil, fmt.Errorf("sage domain %q: at least one invocation is required", spec.ID)
		}
		entry := domain{spec: spec, pathPrefix: prefix, state: StateConfigured,
			stateReason: "SAGE runtime generation has not been activated"}
		for invocationIndex, invocation := range spec.Invocations {
			compiled, shape, err := compileInvocation(invocation)
			if err != nil {
				return nil, fmt.Errorf("sage domain %q invocation[%d]: %w", spec.ID, invocationIndex, err)
			}
			if !withinPrefix(compiled.spec.Path, prefix) {
				return nil, fmt.Errorf("sage domain %q invocation path %q is outside scope %q", spec.ID, compiled.spec.Path, prefix)
			}
			key := spec.Scope.AppID + "\x00" + strings.ToUpper(invocation.Method) + "\x00" + shape
			if owner, exists := seenInvocationKeys[key]; exists {
				return nil, fmt.Errorf("sage domain %q invocation overlaps domain %q", spec.ID, owner)
			}
			seenInvocationKeys[key] = spec.ID
			entry.invocations = append(entry.invocations, compiled)
		}
		result.domains = append(result.domains, entry)
	}
	if err := validateScopeOverlap(result.domains); err != nil {
		return nil, err
	}
	return result, nil
}

func (r *Resolver) Resolve(req Request) (Match, error) {
	if r == nil || !r.enabled {
		return Match{Outcome: OutcomeBypass}, nil
	}
	requestPath, err := normalizeAbsolutePath(req.Path)
	if err != nil {
		return Match{}, fmt.Errorf("normalize request path: %w", err)
	}
	var selected *domain
	for index := range r.domains {
		candidate := &r.domains[index]
		if candidate.spec.Scope.AppID == req.AppID && withinPrefix(requestPath, candidate.pathPrefix) {
			selected = candidate
			break
		}
	}
	if selected == nil {
		return Match{Outcome: OutcomeBypass}, nil
	}
	base := Match{DomainID: selected.spec.ID, DomainVersion: selected.spec.DomainVersion, CommitMode: selected.spec.CommitMode,
		Sidecar: selected.spec.Sidecar, Manifest: selected.spec.Manifest}
	if selected.state != StateReady {
		base.Outcome, base.Reason = OutcomeStale, selected.stateReason
		return base, nil
	}
	for _, invocation := range selected.invocations {
		if !strings.EqualFold(invocation.spec.Method, req.Method) {
			continue
		}
		pathParams, matches := matchPath(invocation.segments, requestPath)
		if !matches {
			continue
		}
		params, err := extractParams(invocation.spec.Params, pathParams, req.Body)
		if err != nil {
			return Match{}, fmt.Errorf("sage domain %q action %s/%s: %w", selected.spec.ID, invocation.spec.Agent, invocation.spec.Tool, err)
		}
		base.Outcome, base.Agent, base.Tool, base.Params = OutcomeMatched, invocation.spec.Agent, invocation.spec.Tool, params
		return base, nil
	}
	base.Outcome = OutcomeUnmodeled
	base.Reason = "request is inside a SAGE-managed scope but matches no declared invocation"
	return base, nil
}

// MarkReady is called only after the enforcer has loaded or reused the exact
// VERIFIED SAGE runtime generation.
func (r *Resolver) MarkReady(domainIDs []string) {
	ready := stringSet(domainIDs)
	for index := range r.domains {
		if _, exists := ready[r.domains[index].spec.ID]; exists {
			r.domains[index].state, r.domains[index].stateReason = StateReady, ""
		}
	}
}

func (r *Resolver) MarkAppsStale(appIDs []string, reason string) {
	changed := stringSet(appIDs)
	staleLogicalDomains := map[string]struct{}{}
	for index := range r.domains {
		if _, exists := changed[r.domains[index].spec.Scope.AppID]; exists {
			staleLogicalDomains[r.domains[index].spec.ID] = struct{}{}
		}
	}
	// A topology drift at any participant invalidates the shared logical
	// generation. Keeping a sibling binding READY would expose stale state.
	for index := range r.domains {
		if _, exists := staleLogicalDomains[r.domains[index].spec.ID]; exists {
			r.domains[index].state, r.domains[index].stateReason = StateStale, reason
		}
	}
}

func (r *Resolver) Snapshot() []Status {
	if r == nil {
		return nil
	}
	result := make([]Status, 0, len(r.domains))
	for _, item := range r.domains {
		result = append(result, Status{ID: item.spec.ID, State: item.state, AppID: item.spec.Scope.AppID,
			PathPrefix: item.pathPrefix, Sidecar: item.spec.Sidecar, Manifest: item.spec.Manifest,
			DomainVersion: item.spec.DomainVersion, Reason: item.stateReason})
	}
	return result
}

func compileInvocation(spec InvocationSpec) (compiledInvocation, string, error) {
	if strings.TrimSpace(spec.Method) == "" || strings.TrimSpace(spec.Agent) == "" || strings.TrimSpace(spec.Tool) == "" {
		return compiledInvocation{}, "", fmt.Errorf("method, agent, and tool are required")
	}
	normalized, err := normalizeAbsolutePath(spec.Path)
	if err != nil {
		return compiledInvocation{}, "", fmt.Errorf("path: %w", err)
	}
	spec.Method, spec.Path = strings.ToUpper(spec.Method), normalized
	parts := splitPath(normalized)
	segments := make([]pathSegment, 0, len(parts))
	shapeParts := make([]string, 0, len(parts))
	seenParams := map[string]struct{}{}
	for _, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			name := strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")
			if name == "" || strings.ContainsAny(name, "{}/*") {
				return compiledInvocation{}, "", fmt.Errorf("invalid path parameter %q", part)
			}
			if _, exists := seenParams[name]; exists {
				return compiledInvocation{}, "", fmt.Errorf("duplicate path parameter %q", name)
			}
			seenParams[name] = struct{}{}
			segments, shapeParts = append(segments, pathSegment{param: name}), append(shapeParts, "{}")
			continue
		}
		if strings.ContainsAny(part, "{}*") {
			return compiledInvocation{}, "", fmt.Errorf("wildcards and partial parameters are not supported")
		}
		segments, shapeParts = append(segments, pathSegment{literal: part}), append(shapeParts, part)
	}
	for name, selector := range spec.Params {
		if strings.TrimSpace(name) == "" {
			return compiledInvocation{}, "", fmt.Errorf("parameter name is empty")
		}
		if !strings.HasPrefix(selector, "body.") && !strings.HasPrefix(selector, "path.") && !strings.HasPrefix(selector, "literal:") {
			return compiledInvocation{}, "", fmt.Errorf("parameter %q has unsupported selector %q", name, selector)
		}
	}
	return compiledInvocation{spec: spec, segments: segments}, "/" + strings.Join(shapeParts, "/"), nil
}

func extractParams(selectors map[string]string, pathParams map[string]string, body []byte) (map[string]any, error) {
	result := make(map[string]any, len(selectors))
	needsBody := false
	for _, selector := range selectors {
		needsBody = needsBody || strings.HasPrefix(selector, "body.")
	}
	var document any
	if needsBody {
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.UseNumber()
		if err := decoder.Decode(&document); err != nil {
			return nil, fmt.Errorf("decode JSON body: %w", err)
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return nil, fmt.Errorf("decode JSON body: trailing JSON value or data")
		}
	}
	keys := make([]string, 0, len(selectors))
	for key := range selectors {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		selector := selectors[key]
		switch {
		case strings.HasPrefix(selector, "literal:"):
			result[key] = strings.TrimPrefix(selector, "literal:")
		case strings.HasPrefix(selector, "path."):
			value, exists := pathParams[strings.TrimPrefix(selector, "path.")]
			if !exists {
				return nil, fmt.Errorf("selector %q references a missing path parameter", selector)
			}
			result[key] = value
		case strings.HasPrefix(selector, "body."):
			value, exists := lookupJSON(document, strings.Split(strings.TrimPrefix(selector, "body."), "."))
			if !exists {
				return nil, fmt.Errorf("selector %q references a missing body field", selector)
			}
			switch value.(type) {
			case string, bool, json.Number, nil:
				result[key] = value
			default:
				return nil, fmt.Errorf("selector %q must resolve to a scalar", selector)
			}
		}
	}
	return result, nil
}

func lookupJSON(value any, parts []string) (any, bool) {
	current := value
	for _, part := range parts {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = mapping[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func matchPath(pattern []pathSegment, candidate string) (map[string]string, bool) {
	parts := splitPath(candidate)
	if len(parts) != len(pattern) {
		return nil, false
	}
	params := map[string]string{}
	for index, segment := range pattern {
		if segment.param != "" {
			params[segment.param] = parts[index]
		} else if segment.literal != parts[index] {
			return nil, false
		}
	}
	return params, true
}

func validateScopeOverlap(domains []domain) error {
	for left := range domains {
		for right := left + 1; right < len(domains); right++ {
			if domains[left].spec.Scope.AppID != domains[right].spec.Scope.AppID {
				continue
			}
			if withinPrefix(domains[left].pathPrefix, domains[right].pathPrefix) || withinPrefix(domains[right].pathPrefix, domains[left].pathPrefix) {
				return fmt.Errorf("sage domains %q and %q have overlapping scopes in app %q",
					domains[left].spec.ID, domains[right].spec.ID, domains[left].spec.Scope.AppID)
			}
		}
	}
	return nil
}

func normalizeAbsolutePath(value string) (string, error) {
	if value == "" || !strings.HasPrefix(value, "/") {
		return "", fmt.Errorf("must be an absolute path")
	}
	if strings.Contains(value, "?") {
		return "", fmt.Errorf("query strings do not participate in SAGE domain matching")
	}
	normalized := path.Clean(value)
	if normalized == "." {
		normalized = "/"
	}
	return normalized, nil
}

func withinPrefix(candidate, prefix string) bool {
	return candidate == prefix || prefix == "/" || strings.HasPrefix(candidate, strings.TrimSuffix(prefix, "/")+"/")
}

func splitPath(value string) []string {
	if value == "/" {
		return nil
	}
	return strings.Split(strings.Trim(value, "/"), "/")
}

func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}
