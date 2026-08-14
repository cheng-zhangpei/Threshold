// Package sidecar defines the trusted extension boundary of Security Runtime.
//
// A sidecar is registered from static server configuration. This first version
// deliberately does not execute plugins from the data path: it establishes the
// immutable ordering, type, endpoint and failure policy that later adapters
// (including SAGE) will consume.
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
	Name       string `yaml:"name"`
	Type       string `yaml:"type"`
	Endpoint   string `yaml:"endpoint"`
	Stage      Stage  `yaml:"stage"`
	Enabled    bool   `yaml:"enabled"`
	FailClosed bool   `yaml:"fail_closed"`
	TimeoutMS  int    `yaml:"timeout_ms"`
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
	Stage      Stage
	Enabled    bool
	FailClosed bool
	TimeoutMS  int
}

type Pipeline struct {
	enabled    bool
	failClosed bool
	sidecars   []Status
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
	pipeline := &Pipeline{enabled: cfg.Enabled, failClosed: cfg.FailClosed}
	for _, spec := range cfg.Sidecars {
		pipeline.sidecars = append(pipeline.sidecars, Status{
			Name: spec.Name, Type: spec.Type, Endpoint: spec.Endpoint, Stage: spec.Stage,
			Enabled: spec.Enabled, FailClosed: cfg.FailClosed || spec.FailClosed, TimeoutMS: spec.TimeoutMS,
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
