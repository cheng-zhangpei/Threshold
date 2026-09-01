// Package sidecar defines the trusted extension boundary of Security Runtime.
//
// A sidecar is registered from static server configuration. The pipeline owns
// deployment-facing facts such as endpoint, transport, timeout and failure
// policy. Runtime plugins bind to a named sidecar rather than independently
// inventing those connection settings.
//
// The current pipeline is intentionally a single, ordered registry. It does
// not yet provide a DAG scheduler, fan-out/fan-in semantics, or continuous
// health probing. RuntimePlugin activation supplies the current startup health
// gate through GetInfo, Configure and GetStatus.

// 简单的说现在的sidecar本质上就是一个sidecar的定义集合罢了

package sidecar

import (
	"fmt"
	"strings"
)

type Stage string

const (
	StagePreCommit     Stage = "pre_commit"
	StageTransactional Stage = "transactional"
	StageObserve       Stage = "observe"
)

type Spec struct {
	Name       string    `yaml:"name"`
	Type       string    `yaml:"type"`
	Endpoint   string    `yaml:"endpoint"`
	Transport  string    `yaml:"transport"`
	TLS        TLSConfig `yaml:"tls"`
	Stage      Stage     `yaml:"stage"`
	Enabled    bool      `yaml:"enabled"`
	FailClosed bool      `yaml:"fail_closed"`
	TimeoutMS  int       `yaml:"timeout_ms"`
}

// TLSConfig contains sidecar client-transport paths. It deliberately lives in
// the sidecar package so a RuntimePlugin can inherit transport ownership from
// its deployment binding without introducing a package cycle.
type TLSConfig struct {
	CAFile     string `yaml:"ca_file"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	ServerName string `yaml:"server_name"`
}

type Config struct {
	Enabled    bool   `yaml:"enabled"`
	FailClosed bool   `yaml:"fail_closed"`
	Sidecars   []Spec `yaml:"sidecars"`
}

// Status is safe to expose to metrics/admin APIs: it has no credentials,
// manifest content, or request data.
type Status struct {
	Name       string
	Type       string
	Endpoint   string
	Transport  string
	Stage      Stage
	Enabled    bool
	FailClosed bool
	TimeoutMS  int
}

type Pipeline struct {
	enabled    bool
	failClosed bool
	sidecars   []Status
	specs      map[string]Spec
}

func ValidateConfig(cfg *Config) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	seen := make(map[string]struct{}, len(cfg.Sidecars))
	for index, spec := range cfg.Sidecars {
		if strings.TrimSpace(spec.Name) == "" {
			return fmt.Errorf("sidecar[%d]: name is required", index)
		}
		if _, exists := seen[spec.Name]; exists {
			return fmt.Errorf("sidecar[%d]: duplicate name %q", index, spec.Name)
		}
		seen[spec.Name] = struct{}{}
		if strings.TrimSpace(spec.Type) == "" {
			return fmt.Errorf("sidecar %q: type is required", spec.Name)
		}
		switch spec.Stage {
		case StagePreCommit, StageTransactional, StageObserve:
		default:
			return fmt.Errorf("sidecar %q: unsupported stage %q", spec.Name, spec.Stage)
		}
		if spec.Enabled && strings.TrimSpace(spec.Endpoint) == "" && spec.Type != "builtin" {
			return fmt.Errorf("sidecar %q: endpoint is required for type %q", spec.Name, spec.Type)
		}
		if spec.Enabled && spec.Type == "runtime_plugin" {
			if spec.Transport != "insecure" && spec.Transport != "tls" {
				return fmt.Errorf("runtime-plugin sidecar %q: transport must be insecure or tls", spec.Name)
			}
			if spec.Transport == "tls" && strings.TrimSpace(spec.TLS.CAFile) == "" {
				return fmt.Errorf("runtime-plugin sidecar %q: tls.ca_file is required", spec.Name)
			}
			if (spec.TLS.CertFile == "") != (spec.TLS.KeyFile == "") {
				return fmt.Errorf("runtime-plugin sidecar %q: tls.cert_file and tls.key_file must be configured together", spec.Name)
			}
		}
		if spec.TimeoutMS < 0 {
			return fmt.Errorf("sidecar %q: timeout_ms must not be negative", spec.Name)
		}
	}
	return nil
}

func NewPipeline(cfg *Config) (*Pipeline, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if cfg == nil {
		return &Pipeline{}, nil
	}
	pipeline := &Pipeline{enabled: cfg.Enabled, failClosed: cfg.FailClosed, specs: make(map[string]Spec)}
	for _, spec := range cfg.Sidecars {
		pipeline.specs[spec.Name] = spec
		pipeline.sidecars = append(pipeline.sidecars, Status{
			Name: spec.Name, Type: spec.Type, Endpoint: spec.Endpoint, Stage: spec.Stage,
			Transport: spec.Transport, Enabled: spec.Enabled, FailClosed: cfg.FailClosed || spec.FailClosed, TimeoutMS: spec.TimeoutMS,
		})
	}
	return pipeline, nil
}

func (p *Pipeline) Enabled() bool { return p != nil && p.enabled }

func (p *Pipeline) Snapshot() []Status {
	if p == nil {
		return nil
	}
	return append([]Status(nil), p.sidecars...)
}

// Lookup returns the immutable deployment binding for one configured sidecar.
// Callers must not retain or mutate the returned value; it is copied so a
// Runtime generation owns a stable connection definition after activation.
func (p *Pipeline) Lookup(name string) (Spec, Status, bool) {
	if p == nil {
		return Spec{}, Status{}, false
	}
	spec, exists := p.specs[name]
	if !exists {
		return Spec{}, Status{}, false
	}
	for _, status := range p.sidecars {
		if status.Name == name {
			return spec, status, true
		}
	}
	return Spec{}, Status{}, false
}
