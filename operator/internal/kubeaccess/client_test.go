package kubeaccess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	api "k8s.io/client-go/tools/clientcmd/api"
)

func secureFixture(t *testing.T) (*rest.Config, *httptest.Server, *atomic.Int32) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	issue := func(serial int64, client bool) ([]byte, []byte) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "probe-test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
		if client {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			c.DNSNames = []string{"minikube"}
		}
		der, e := x509.CreateCertificate(rand.Reader, c, ca, &k.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		priv, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
	}
	serverCert, serverKey := issue(2, false)
	clientCert, clientKey := issue(3, true)
	pair, err := tls.X509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	count := &atomic.Int32{}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("probe attempted mutation", r.Method)
			w.WriteHeader(405)
			return
		}
		count.Add(1)
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"gitVersion":"v1.34.0"}`)
		case "/readyz":
			fmt.Fprint(w, "ok")
		case "/api/v1/nodes":
			fmt.Fprint(w, `{"items":[{"metadata":{"name":"minikube"},"status":{"conditions":[{"type":"Ready","status":"True"}],"addresses":[{"type":"InternalIP","address":"192.168.49.2"}]}}]}`)
		case "/api/v1/namespaces/kube-system/pods":
			fmt.Fprint(w, `{"items":[{"metadata":{"name":"apiserver"},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}]}`)
		case "/apis/storage.k8s.io/v1/storageclasses":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(404)
		}
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return &rest.Config{Host: s.URL, TLSClientConfig: rest.TLSClientConfig{CAData: caPEM, CertData: clientCert, KeyData: clientKey, ServerName: "minikube"}}, s, count
}

func TestVerifiedClientCertificateProbeAndForbiddenResource(t *testing.T) {
	cfg, _, count := secureFixture(t)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := c.Probe(context.Background())
	if r.Version != "v1.34.0" || len(r.Nodes) != 1 || !r.Nodes[0].Ready || r.Nodes[0].InternalIP != "192.168.49.2" || len(r.SystemPods) != 1 || r.SystemPods[0].ReadyContainers != 1 || len(r.Checks) != 5 || count.Load() != 5 {
		t.Fatalf("incomplete verified probe: %+v", r)
	}
	if r.Checks[4].Status != 403 || r.Checks[4].OK {
		t.Fatal("RBAC denial reported as success")
	}
	for _, check := range r.Checks[:4] {
		if !check.OK {
			t.Fatal(check)
		}
	}
}

func TestWrongServerNameAndCanceledRequestFailClosed(t *testing.T) {
	cfg, _, count := secureFixture(t)
	cfg.ServerName = "not-minikube"
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, check := range c.Probe(context.Background()).Checks {
		if check.OK {
			t.Fatal("accepted wrong certificate hostname")
		}
	}
	if count.Load() != 0 {
		t.Fatal("unverified request reached handler")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, check := range c.Probe(ctx).Checks {
		if check.OK {
			t.Fatal("ignored cancellation")
		}
	}
}

func TestUnsafeTransportConfigurationRejected(t *testing.T) {
	cfg, _, _ := secureFixture(t)
	for _, mutate := range []func(*rest.Config){
		func(c *rest.Config) { c.Host = "http://127.0.0.1" },
		func(c *rest.Config) { c.Insecure = true },
		func(c *rest.Config) { c.CAData = nil },
		func(c *rest.Config) { c.KeyData = nil },
		func(c *rest.Config) { c.BearerToken = "not-a-real-token" },
		func(c *rest.Config) { c.ExecProvider = &api.ExecConfig{Command: "do-not-execute"} },
	} {
		copy := rest.CopyConfig(cfg)
		mutate(copy)
		if _, err := New(copy); err == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
}

func TestUntrustedServerCAAndUntrustedClientIdentityRejected(t *testing.T) {
	cfg, _, count := secureFixture(t)
	other, _, _ := secureFixture(t)
	for _, mutate := range []func(*rest.Config){
		func(c *rest.Config) { c.CAData = other.CAData },
		func(c *rest.Config) { c.CertData, c.KeyData = other.CertData, other.KeyData },
	} {
		copy := rest.CopyConfig(cfg)
		mutate(copy)
		c, err := New(copy)
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range c.Probe(context.Background()).Checks {
			if check.OK {
				t.Fatal("untrusted TLS identity accepted")
			}
		}
		c.Close()
	}
	if count.Load() != 0 {
		t.Fatal("untrusted identity reached API handler")
	}
}

func TestStorageClassProjectionAndInvalidResponses(t *testing.T) {
	var r Report
	if err := r.decode("/apis/storage.k8s.io/v1/storageclasses", []byte(`{"items":[{"metadata":{"name":"standard","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":"k8s.io/minikube-hostpath"}]}`)); err != nil {
		t.Fatal(err)
	}
	if len(r.StorageClasses) != 1 || !r.StorageClasses[0].Default || r.StorageClasses[0].Provisioner != "k8s.io/minikube-hostpath" {
		t.Fatal("wrong storage projection", r)
	}
	if r.decode("/version", []byte(`{}`)) == nil || r.decode("/version", []byte(`invalid`)) == nil || r.decode("/readyz", []byte("failed")) == nil {
		t.Fatal("invalid response accepted")
	}
}

func TestExplicitKubeconfigLoadRejectsCredentialExecutables(t *testing.T) {
	cfg, _, _ := secureFixture(t)
	path := filepath.Join(t.TempDir(), "kubeconfig.yaml")
	raw := api.NewConfig()
	raw.CurrentContext = "external"
	raw.Clusters["cluster"] = &api.Cluster{Server: cfg.Host, TLSServerName: "minikube", CertificateAuthorityData: cfg.CAData}
	raw.AuthInfos["client"] = &api.AuthInfo{ClientCertificateData: cfg.CertData, ClientKeyData: cfg.KeyData}
	raw.Contexts["external"] = &api.Context{Cluster: "cluster", AuthInfo: "client"}
	if err := clientcmd.WriteToFile(*raw, path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.ServerName != "minikube" {
		t.Fatal("cannot load explicit verified config", err)
	}
	raw.AuthInfos["client"].Exec = &api.ExecConfig{Command: "do-not-execute"}
	if err := clientcmd.WriteToFile(*raw, path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("external credential executable accepted")
	}
	if _, err := Load(""); err == nil {
		t.Fatal("implicit administrator config accepted")
	}
}
