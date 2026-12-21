package iptables

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopeConfig(t *testing.T) {
	s, err := Load("scope.example.yaml")
	if err != nil || s != (Scope{1000, 18080, 15001}) {
		t.Fatal(s, err)
	}
	add, del, err := s.Preview()
	if err != nil || !strings.Contains(add, "--comment "+marker) || !strings.HasPrefix(add, "*nat\n-N "+chain+"\n-A "+chain+" ") || !strings.HasPrefix(del, "*nat\n-D OUTPUT ") || !strings.HasSuffix(del, "-X "+chain+"\nCOMMIT\n") {
		t.Fatal(add, del, err)
	}
	path := filepath.Join(t.TempDir(), "bad.yaml")
	for _, input := range []string{"app_uid: 0", "app_uid: 1000\nunknown: true", "app_uid: 1000\n---\napp_uid: 1001", "app_uid: 1000\nproxy_port: 18080"} {
		if err := os.WriteFile(path, []byte("target_port: 18080\nproxy_port: 15001\n"+input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal(input)
		}
	}
}
