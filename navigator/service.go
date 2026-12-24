package navigator

import (
	"Threshold/pkg/proto/pb"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// 每个控制面只有一个 Watch，与浏览器数和客户端数无关。
func (c *Catalog) Start(ctx context.Context, cfg *tls.Config) error {
	for _, cl := range c.cfg.Clusters {
		tc := cfg.Clone()
		tc.ServerName = cl.DiscoveryName
		addr := cl.WatchAddress
		if addr == "" {
			addr = cl.Discovery
		}
		conn, err := grpc.NewClient("dns:///"+addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			delay := time.Second
			for ctx.Err() == nil {
				if c.watch(ctx, cl.ID, pb.NewGatewayDiscoveryClient(conn)) {
					delay = time.Second
				}
				c.mu.Lock()
				s := c.samples[cl.ID]
				s.offline = true
				c.samples[cl.ID] = s
				c.mu.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay/2 + rand.N(delay/2)):
				}
				delay = min(30*time.Second, delay*2)
			}
		}()
	}
	return nil
}

func (c *Catalog) watch(parent context.Context, id string, client pb.GatewayDiscoveryClient) bool {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	timer := time.AfterFunc(time.Minute, cancel)
	defer timer.Stop()
	stream, err := client.Watch(ctx, &pb.WatchGatewaysRequest{})
	if err != nil {
		return false
	}
	received := false
	for {
		msg, err := stream.Recv()
		if err != nil || !timer.Reset(time.Minute) || ctx.Err() != nil || c.accept(id, msg, time.Now()) != nil {
			return received
		}
		received = true
	}
}

type Assignment struct {
	ID            string `json:"id"`
	Discovery     string `json:"discovery"`
	DiscoveryName string `json:"discoveryName"`
	GatewayName   string `json:"gatewayName"`
	LeaseSeconds  int    `json:"leaseSeconds"`
}

// 只信任 mTLS 已验证的叶证书，绝不接受浏览器或客户端自报的身份。
func (c *Catalog) Handler(page []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(403)
			return
		}
		fp := fmt.Sprintf("%x", sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/assign" {
			target := r.URL.Query().Get("target")
			if !slices.ContainsFunc(c.cfg.Grants, func(g Grant) bool { return g.Fingerprint == fp && g.Target == target }) {
				w.WriteHeader(403)
				return
			}
			cl, ok := c.choose(fp, target, time.Now())
			if !ok {
				w.WriteHeader(503)
				return
			}
			json.NewEncoder(w).Encode(Assignment{cl.ID, cl.Discovery, cl.DiscoveryName, cl.GatewayName, 60})
			return
		}
		if !slices.Contains(c.cfg.Admins, fp) {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/api/monitor":
			json.NewEncoder(w).Encode(map[string]any{"clusters": c.Reports(time.Now())})
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
		default:
			http.NotFound(w, r)
		}
	})
}

var ErrDenied = errors.New("navigator: device or target not authorized")

// 只访问管理员指定的 TLS 引导地址，拒绝跳转，不能把设备身份带到其他站点。
func Resolve(ctx context.Context, addr, target string, cfg *tls.Config) (Assignment, error) {
	var a Assignment
	if !validAddress(addr) {
		return a, fmt.Errorf("invalid navigator address")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/api/assign?target="+url.QueryEscape(target), nil)
	if err != nil {
		return a, err
	}
	res, err := client.Do(req)
	if err != nil {
		return a, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusForbidden {
		return a, ErrDenied
	}
	if res.StatusCode != 200 {
		return a, fmt.Errorf("navigator status %d", res.StatusCode)
	}
	if json.NewDecoder(res.Body).Decode(&a) != nil || a.ID == "" || !validAddress(a.Discovery) || a.DiscoveryName == "" || a.GatewayName == "" || a.LeaseSeconds < 10 || a.LeaseSeconds > 300 {
		return Assignment{}, fmt.Errorf("invalid navigator assignment")
	}
	return a, nil
}
