// Package kubeaccess provides a credential-safe, read-only API connectivity
// probe. This is the first Operator development step, not a reconciler.
package kubeaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Load reads only the explicitly supplied kubeconfig; there is no implicit
// administrator config or in-cluster fallback. External credential executables
// are rejected rather than executed from a transferred configuration file.
func Load(path string) (*rest.Config, error) {
	if path == "" {
		return nil, fmt.Errorf("explicit kubeconfig path required")
	}
	raw, err := clientcmd.LoadFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot load kubeconfig")
	}
	current := raw.Contexts[raw.CurrentContext]
	if current == nil {
		return nil, fmt.Errorf("current context missing")
	}
	auth := raw.AuthInfos[current.AuthInfo]
	cluster := raw.Clusters[current.Cluster]
	if auth == nil || cluster == nil {
		return nil, fmt.Errorf("context identity or cluster missing")
	}
	if auth.Exec != nil || auth.AuthProvider != nil {
		return nil, fmt.Errorf("external credential providers are not permitted by this probe")
	}
	if cluster.ProxyURL != "" {
		return nil, fmt.Errorf("explicit proxy URLs are not supported by this direct probe")
	}
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*raw, raw.CurrentContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("cannot resolve kubeconfig")
	}
	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validate(cfg *rest.Config) error {
	if cfg == nil {
		return fmt.Errorf("Kubernetes configuration required")
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("a direct HTTPS API server URL is required")
	}
	if cfg.Insecure {
		return fmt.Errorf("TLS verification must remain enabled")
	}
	if len(cfg.CAData) == 0 && cfg.CAFile == "" {
		return fmt.Errorf("cluster CA required")
	}
	if (len(cfg.CertData) == 0 && cfg.CertFile == "") || (len(cfg.KeyData) == 0 && cfg.KeyFile == "") {
		return fmt.Errorf("client certificate and key required")
	}
	if cfg.ExecProvider != nil || cfg.AuthProvider != nil || cfg.Username != "" || cfg.Password != "" || cfg.BearerToken != "" || cfg.BearerTokenFile != "" || cfg.Impersonate.UserName != "" || len(cfg.Impersonate.Groups) != 0 || len(cfg.Impersonate.Extra) != 0 || cfg.Impersonate.UID != "" {
		return fmt.Errorf("only direct client-certificate identity is supported by this probe")
	}
	return nil
}

type Client struct {
	host, serverName string
	http             *http.Client
}

// New keeps CA validation and kubeconfig tls-server-name, which is important
// when an IP-based TCP forwarder reaches a certificate issued for minikube.
func New(cfg *rest.Config) (*Client, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	copy := rest.CopyConfig(cfg)
	copy.Timeout = 10 * time.Second
	copy.UserAgent = "threshold-operator-readonly-probe"
	copy.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	hc, err := rest.HTTPClientFor(copy)
	if err != nil {
		return nil, fmt.Errorf("cannot initialize verified TLS transport")
	}
	// Never carry cluster identity to a redirected endpoint.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{host: strings.TrimRight(copy.Host, "/"), serverName: copy.ServerName, http: hc}, nil
}

type Check struct {
	Path   string `json:"path"`
	Status int    `json:"http_status,omitempty"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}
type Node struct {
	Name       string `json:"name"`
	Ready      bool   `json:"ready"`
	InternalIP string `json:"internal_ip"`
}
type Pod struct {
	Name            string `json:"name"`
	Phase           string `json:"phase"`
	ReadyContainers int    `json:"ready_containers"`
	Containers      int    `json:"containers"`
}
type StorageClass struct {
	Name        string `json:"name"`
	Provisioner string `json:"provisioner"`
	Default     bool   `json:"default"`
}
type Report struct {
	Server         string         `json:"server"`
	TLSServerName  string         `json:"tls_server_name"`
	Version        string         `json:"version,omitempty"`
	Nodes          []Node         `json:"nodes,omitempty"`
	SystemPods     []Pod          `json:"system_pods,omitempty"`
	StorageClasses []StorageClass `json:"storage_classes,omitempty"`
	Checks         []Check        `json:"checks"`
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

// Probe only issues GETs. A 403 means the TLS connection reached Kubernetes,
// but that resource is not authorized; it is not reported as a network failure.
func (c *Client) Probe(ctx context.Context) Report {
	r := Report{Server: c.host, TLSServerName: c.serverName}
	for _, path := range []string{"/version", "/readyz", "/api/v1/nodes", "/api/v1/namespaces/kube-system/pods", "/apis/storage.k8s.io/v1/storageclasses"} {
		body, check := c.get(ctx, path)
		if check.OK {
			if err := r.decode(path, body); err != nil {
				check.OK = false
				check.Error = "invalid API response"
			}
		}
		r.Checks = append(r.Checks, check)
	}
	return r
}

func (c *Client) get(ctx context.Context, path string) ([]byte, Check) {
	check := Check{Path: path}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.host+path, nil)
	if err != nil {
		check.Error = "cannot construct request"
		return nil, check
	}
	res, err := c.http.Do(req)
	if err != nil {
		check.Error = err.Error()
		return nil, check
	}
	defer res.Body.Close()
	check.Status = res.StatusCode
	if res.StatusCode != http.StatusOK {
		check.Error = fmt.Sprintf("API returned HTTP %d", res.StatusCode)
		return nil, check
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		check.Error = "unreadable or oversized API response"
		return nil, check
	}
	check.OK = true
	return body, check
}

// Decode a deliberately small metadata projection; do not dump API responses
// or credentials. Secrets are never requested by this probe.
func (r *Report) decode(path string, body []byte) error {
	if path == "/readyz" {
		if strings.TrimSpace(string(body)) != "ok" {
			return fmt.Errorf("API not ready")
		}
		return nil
	}
	if path == "/version" {
		var v struct{ GitVersion string }
		if err := json.Unmarshal(body, &v); err != nil {
			return err
		}
		if v.GitVersion == "" {
			return fmt.Errorf("version missing")
		}
		r.Version = v.GitVersion
		return nil
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string
				Annotations map[string]string
			}
			Provisioner string
			Status      struct {
				Phase             string
				Conditions        []struct{ Type, Status string }
				Addresses         []struct{ Type, Address string }
				ContainerStatuses []struct{ Ready bool }
			}
		}
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	for _, item := range list.Items {
		switch path {
		case "/api/v1/nodes":
			n := Node{Name: item.Metadata.Name}
			for _, cond := range item.Status.Conditions {
				if cond.Type == "Ready" {
					n.Ready = cond.Status == "True"
				}
			}
			for _, addr := range item.Status.Addresses {
				if addr.Type == "InternalIP" {
					n.InternalIP = addr.Address
				}
			}
			r.Nodes = append(r.Nodes, n)
		case "/api/v1/namespaces/kube-system/pods":
			p := Pod{Name: item.Metadata.Name, Phase: item.Status.Phase, Containers: len(item.Status.ContainerStatuses)}
			for _, cs := range item.Status.ContainerStatuses {
				if cs.Ready {
					p.ReadyContainers++
				}
			}
			r.SystemPods = append(r.SystemPods, p)
		case "/apis/storage.k8s.io/v1/storageclasses":
			r.StorageClasses = append(r.StorageClasses, StorageClass{Name: item.Metadata.Name, Provisioner: item.Provisioner, Default: item.Metadata.Annotations["storageclass.kubernetes.io/is-default-class"] == "true"})
		}
	}
	return nil
}
