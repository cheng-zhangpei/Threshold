package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
	"Threshold/server/security/sidecar"
	"Threshold/server/security/upstream"
)

// ValidateRuntimeConfig performs structural validation without configuring or
// contacting external Runtime processes. It is safe before a Raft proposal.
func ValidateRuntimeConfig(cfg RuntimeConfig) error {
	var appIDs []string
	if cfg.Upstream != nil {
		for _, app := range cfg.Upstream.Apps {
			appIDs = append(appIDs, app.ID)
		}
	}
	if _, err := semantic.NewManager(semanticConfig(cfg.SemanticParsers), appIDs); err != nil {
		return err
	}
	if err := upstream.ValidateConfig(cfg.Upstream); err != nil {
		return err
	}
	if err := authz.ValidateAuthzConfig(cfg.Authz); err != nil {
		return err
	}
	if err := filter.ValidateFilterConfig(cfg.Filter); err != nil {
		return err
	}
	if err := sidecar.ValidateConfig(cfg.Sidecars); err != nil {
		return err
	}
	pipeline, err := sidecar.NewPipeline(cfg.Sidecars)
	if err != nil {
		return err
	}
	bound, err := runtimeplugin.BindSidecars(cfg.RuntimePlugins, pipeline)
	if err != nil {
		return err
	}
	var ids []string
	if cfg.Upstream != nil {
		for _, app := range cfg.Upstream.Apps {
			ids = append(ids, app.ID)
		}
	}
	return runtimeplugin.ValidateConfig(bound, ids)
}
