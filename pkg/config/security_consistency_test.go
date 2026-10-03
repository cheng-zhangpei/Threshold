package config

import "testing"

func TestClusterSecurityModeValidation(t *testing.T) {
	for _, mode := range []string{"", "strict", "relaxed"} {
		cfg, err := ParseServerConfig([]byte("security_runtime:\n  enabled: true\n  cluster_security:\n    mode: \"" + mode + "\"\n"))
		if err != nil {
			t.Fatal(mode, err)
		}
		want := mode
		if want == "" {
			want = ClusterSecurityStrict
		}
		if cfg.SecurityRuntime.ClusterSecurity.EffectiveMode() != want {
			t.Fatal("unsafe default", mode)
		}
	}
	for _, mode := range []string{"eventually", "Strict", "typo"} {
		if _, err := ParseServerConfig([]byte("security_runtime:\n  cluster_security:\n    mode: " + mode + "\n")); err == nil {
			t.Fatal("accepted unknown mode", mode)
		}
	}
}
