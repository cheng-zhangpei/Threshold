package kubeaccess

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/client-go/rest"
	api "k8s.io/client-go/tools/clientcmd/api"
)

func serviceAccountConfig() *rest.Config {
	return &rest.Config{Host: "https://kubernetes.default.svc", TLSClientConfig: rest.TLSClientConfig{CAFile: "/mounted/ca.crt"}, BearerToken: "test-only-token", BearerTokenFile: "/mounted/token"}
}

func TestOperatorIdentitySelection(t *testing.T) {
	called := false
	loader := func() (*rest.Config, error) { called = true; return serviceAccountConfig(), nil }
	if _, err := loadOperator("explicit.yaml", true, loader); err == nil || called {
		t.Fatal("mixed source reached credential loader")
	}
	if _, err := loadOperator("", false, loader); err == nil || called {
		t.Fatal("missing local identity implicitly fell back")
	}
	if _, err := loadOperator("missing-local-config.yaml", false, loader); err == nil || called {
		t.Fatal("failed local identity implicitly fell back")
	}
	cfg, err := loadOperator("", true, loader)
	if err != nil || !called || cfg.BearerTokenFile != "/mounted/token" {
		t.Fatal("in-cluster source not preserved", err)
	}
	_, err = loadOperator("", true, func() (*rest.Config, error) { return nil, fmt.Errorf("secret-loader-content") })
	if err == nil || strings.Contains(err.Error(), "secret-loader-content") {
		t.Fatal("credential loader error exposed or hidden failure")
	}
	// 外部普通进程不具备 Pod 身份时，只返回错误，不探测全局 kubeconfig。
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if _, err := LoadOperator("", true); err == nil {
		t.Fatal("accepted non-cluster environment")
	}
}

func TestServiceAccountConfigBoundaries(t *testing.T) {
	cases := map[string]func(*rest.Config){
		"http":               func(c *rest.Config) { c.Host = "http://kubernetes.default.svc" },
		"userinfo":           func(c *rest.Config) { c.Host = "https://user@kubernetes.default.svc" },
		"insecure":           func(c *rest.Config) { c.Insecure = true },
		"missing-ca":         func(c *rest.Config) { c.CAFile = "" },
		"missing-token":      func(c *rest.Config) { c.BearerToken = "" },
		"static-token-only":  func(c *rest.Config) { c.BearerTokenFile = "" },
		"client-certificate": func(c *rest.Config) { c.CertFile = "client.crt" },
		"impersonation":      func(c *rest.Config) { c.Impersonate.UserName = "administrator" },
		"external-provider":  func(c *rest.Config) { c.AuthProvider = &api.AuthProviderConfig{Name: "external"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := serviceAccountConfig()
			change(cfg)
			if _, err := loadOperator("", true, func() (*rest.Config, error) { return cfg, nil }); err == nil {
				t.Fatal("accepted invalid identity")
			}
		})
	}
	if err := validateServiceAccount(nil); err == nil {
		t.Fatal("nil configuration accepted")
	}
	original := serviceAccountConfig()
	copy, err := loadOperator("", true, func() (*rest.Config, error) { return original, nil })
	if err != nil {
		t.Fatal(err)
	}
	copy.Host = "changed"
	if original.Host == copy.Host {
		t.Fatal("caller mutated source configuration")
	}
}

// 使用真实 HTTPS transport 验证 Token 文件被采用且服务端身份仍被验证。
// 这不是 ServiceAccount 签发、RBAC admission 或长时间 Token 轮换集成测试。
func TestServiceAccountVerifiedTransport(t *testing.T) {
	trusted, fixture, _ := secureFixture(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer file-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/denied" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	server.TLS = &tls.Config{Certificates: fixture.TLS.Certificates, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("file-token"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &rest.Config{Host: server.URL, TLSClientConfig: rest.TLSClientConfig{CAData: trusted.CAData, ServerName: "minikube"}, BearerToken: "stale-initial-token", BearerTokenFile: file}
	loaded, err := loadOperator("", true, func() (*rest.Config, error) { return cfg, nil })
	if err != nil {
		t.Fatal(err)
	}
	hc, err := rest.HTTPClientFor(loaded)
	if err != nil {
		t.Fatal(err)
	}
	defer hc.CloseIdleConnections()
	for path, expected := range map[string]int{"/readyz": http.StatusOK, "/denied": http.StatusForbidden} {
		resp, err := hc.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != expected {
			t.Fatal("token/permission result mismatch", resp.StatusCode)
		}
	}
	wrong := rest.CopyConfig(loaded)
	wrong.ServerName = "wrong-server-name"
	bad, err := rest.HTTPClientFor(wrong)
	if err != nil {
		t.Fatal(err)
	}
	defer bad.CloseIdleConnections()
	if resp, err := bad.Get(server.URL + "/readyz"); err == nil {
		resp.Body.Close()
		t.Fatal("TLS name mismatch accepted")
	}
}
