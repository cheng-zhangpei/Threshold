package consensus

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "go.etcd.io/raft/v3/raftpb"
)

// Host runs authenticated, bounded peer transport separately from client RPCs.
// TLS is required except for an explicitly opted-in loopback development test.
type HostConfig struct {
	Listen                 string
	HealthListen           string
	Peers                  map[uint64]string
	Secret                 string
	GroupID                string
	Tick                   time.Duration
	PeerTimeout            time.Duration
	ServerTLS              *tls.Config
	ClientTLS              *tls.Config
	AllowLoopbackPlaintext bool
}
type delivery struct{ message pb.Message }
type Host struct {
	group        *Group
	cfg          HostConfig
	server       *http.Server
	healthServer *http.Server
	client       *http.Client
	listener     net.Listener
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	queues       map[uint64]chan delivery
	close        sync.Once
	readyMu      sync.RWMutex
	ready        func(context.Context) error
	peerMu       sync.RWMutex
	peers        map[uint64]string
	closing      bool
	peerIndex    uint64
	incoming     chan struct{}
	barriers     chan struct{}
}

func StartHost(group *Group, cfg HostConfig) (*Host, error) {
	if cfg.PeerTimeout == 0 {
		cfg.PeerTimeout = 5 * time.Second
	}
	if cfg.PeerTimeout < time.Second || cfg.PeerTimeout > time.Minute {
		return nil, fmt.Errorf("raft host: peer timeout must be between 1s and 1m")
	}
	if len(cfg.Secret) < 32 || cfg.GroupID == "" || cfg.Tick < 10*time.Millisecond {
		return nil, fmt.Errorf("raft host: secret>=32 bytes, group ID and tick>=10ms required")
	}
	if cfg.GroupID != group.cfg.GroupID {
		return nil, fmt.Errorf("raft host: group mismatch")
	}
	plain := cfg.ServerTLS == nil || cfg.ClientTLS == nil
	if (cfg.ServerTLS == nil) != (cfg.ClientTLS == nil) {
		return nil, fmt.Errorf("raft host: configure both server and client TLS")
	}
	if plain && !cfg.AllowLoopbackPlaintext {
		return nil, fmt.Errorf("raft host: TLS required")
	}
	if !plain && (cfg.ServerTLS.MinVersion < tls.VersionTLS12 || cfg.ClientTLS.MinVersion < tls.VersionTLS12 || cfg.ServerTLS.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ServerTLS.ClientCAs == nil || cfg.ClientTLS.RootCAs == nil || cfg.ClientTLS.InsecureSkipVerify || len(cfg.ServerTLS.Certificates) == 0 || len(cfg.ClientTLS.Certificates) == 0) {
		return nil, fmt.Errorf("raft host: verified mutual TLS 1.2+ required")
	}
	loopback := func(addr string) bool {
		host, _, err := net.SplitHostPort(addr)
		ip := net.ParseIP(host)
		return err == nil && ip != nil && ip.IsLoopback()
	}
	if plain && !loopback(cfg.Listen) {
		return nil, fmt.Errorf("raft host: plaintext must bind loopback")
	}
	if cfg.Peers[group.cfg.ID] == "" {
		return nil, fmt.Errorf("raft host: advertised self address required")
	}
	for id, addr := range cfg.Peers {
		if id == 0 {
			return nil, fmt.Errorf("raft host: invalid peer")
		}
		if plain && !loopback(addr) {
			return nil, fmt.Errorf("raft host: plaintext peers must be loopback")
		}
		host, port, err := net.SplitHostPort(addr)
		p, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || p < 1 || p > 65535 || strings.ContainsAny(host, "/?#@") {
			return nil, fmt.Errorf("raft host: invalid peer endpoint")
		}
	}
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	transport := &http.Transport{TLSClientConfig: cfg.ClientTLS, MaxIdleConns: 16, MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute, ResponseHeaderTimeout: cfg.PeerTimeout}
	h := &Host{group: group, cfg: cfg, listener: l, ctx: ctx, cancel: cancel, client: &http.Client{Transport: transport, Timeout: cfg.PeerTimeout}, queues: map[uint64]chan delivery{}, incoming: make(chan struct{}, 8), barriers: make(chan struct{}, 64)}
	h.peers = make(map[uint64]string, len(cfg.Peers))
	for id, addr := range cfg.Peers {
		h.peers[id] = addr
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/raft", h.receive)
	mux.HandleFunc("/barrier", h.barrier)
	h.server = &http.Server{Handler: h.authenticate(mux), ReadHeaderTimeout: time.Second, ReadTimeout: cfg.PeerTimeout, WriteTimeout: 2 * cfg.PeerTimeout, MaxHeaderBytes: 8192}
	if cfg.HealthListen != "" {
		probe, err := net.Listen("tcp", cfg.HealthListen)
		if err != nil {
			cancel()
			l.Close()
			return nil, err
		}
		// Probe traffic cannot present peer mTLS credentials. This separate port
		// exposes only status codes, never Raft, administrator APIs or secrets.
		h.healthServer = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || (r.URL.Path != "/health/live" && r.URL.Path != "/health/ready") {
				http.NotFound(w, r)
				return
			}
			h.authenticate(mux).ServeHTTP(w, r)
		}), ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: 4 * time.Second, MaxHeaderBytes: 8192}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			if err := h.healthServer.Serve(probe); err != nil && err != http.ErrServerClosed {
				log.Printf("[raft_transport] probe failed: %v", err)
				h.cancel()
			}
		}()
	}
	if !plain {
		h.listener = tls.NewListener(l, cfg.ServerTLS)
	}
	for id := range cfg.Peers {
		if id == group.cfg.ID {
			continue
		}
		queue := make(chan delivery, 64)
		h.queues[id] = queue
		h.wg.Add(1)
		go h.sender(id, queue)
	}
	h.wg.Add(2)
	go func() {
		defer h.wg.Done()
		if err := h.server.Serve(h.listener); err != nil && err != http.ErrServerClosed {
			log.Printf("[raft_transport] serve failed: %v", err)
			h.cancel()
		}
	}()
	go h.loop()
	return h, nil
}
func (h *Host) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && (r.URL.Path == "/health/live" || r.URL.Path == "/health/ready") {
			if _, err := h.group.Status(); err != nil {
				http.Error(w, "unavailable", 503)
				return
			}
			select {
			case <-h.ctx.Done():
				http.Error(w, "stopped", 503)
				return
			default:
			}
			if r.URL.Path == "/health/ready" {
				h.readyMu.RLock()
				ready := h.ready
				h.readyMu.RUnlock()
				if ready == nil {
					http.Error(w, "not attached", 503)
					return
				}
				if err := ready(r.Context()); err != nil {
					http.Error(w, "not ready", 503)
					return
				}
			}
			w.WriteHeader(200)
			return
		}
		if r.Method != "POST" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+h.cfg.Secret)) != 1 || r.Header.Get("X-Threshold-Group") != h.cfg.GroupID {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Bound authenticated bodies separately from read barriers, so bursts of
		// admission checks cannot monopolize replication message capacity.
		budget := h.incoming
		if r.URL.Path == "/barrier" {
			budget = h.barriers
		}
		select {
		case budget <- struct{}{}:
			defer func() { <-budget }()
		default:
			http.Error(w, "peer request budget exhausted", 503)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SetReadiness keeps liveness independent of quorum, preventing restart loops
// during an ordinary partition. Readiness waits for quorum and local policy.
func (h *Host) SetReadiness(ready func(context.Context) error) {
	h.readyMu.Lock()
	h.ready = ready
	h.readyMu.Unlock()
}

func (h *Host) receive(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<20))
	if err != nil {
		http.Error(w, "message too large", 413)
		return
	}
	var m pb.Message
	if err := m.Unmarshal(raw); err != nil {
		http.Error(w, "invalid message", 400)
		return
	}
	h.peerMu.RLock()
	_, known := h.peers[m.From]
	h.peerMu.RUnlock()
	if !known || m.From == h.group.cfg.ID || m.To != h.group.cfg.ID {
		http.Error(w, "invalid member", 403)
		return
	}
	// External peers cannot bypass Node's command preparation with MsgProp or
	// local administrative messages, even when they hold a transport credential.
	if m.Type == pb.MsgProp || m.Type == pb.MsgHup || m.Type == pb.MsgBeat {
		http.Error(w, "invalid message type", 403)
		return
	}
	if err := h.group.Step(m); err != nil {
		http.Error(w, "step rejected", 409)
		return
	}
	w.WriteHeader(204)
}
func (h *Host) barrier(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.Header.Get("X-Threshold-Node"), 10, 64)
	if err != nil || !h.group.HasMember(id) {
		http.Error(w, "not a member", 403)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if _, err := h.group.ReadResource(ctx, "runtime_config", "current"); err != nil {
		http.Error(w, "no quorum or not leader", 503)
		return
	}
	status, err := h.group.Status()
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	json.NewEncoder(w).Encode(struct{ Index uint64 }{status.Applied})
}
func (h *Host) call(ctx context.Context, id uint64, path string, body []byte) ([]byte, error) {
	h.peerMu.RLock()
	addr, ok := h.peers[id]
	h.peerMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("raft transport: unknown leader")
	}
	scheme := "https"
	if h.cfg.ClientTLS == nil {
		scheme = "http"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", scheme+"://"+addr+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.cfg.Secret)
	req.Header.Set("X-Threshold-Group", h.cfg.GroupID)
	req.Header.Set("X-Threshold-Node", strconv.FormatUint(h.group.cfg.ID, 10))
	res, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("raft transport: peer rejected %s (%d)", path, res.StatusCode)
	}
	return raw, nil
}
func (h *Host) sender(id uint64, queue <-chan delivery) {
	defer h.wg.Done()
	for {
		select {
		case <-h.ctx.Done():
			return
		case d := <-queue:
			raw, err := d.message.Marshal()
			if err == nil {
				_, err = h.call(h.ctx, id, "/raft", raw)
			}
			if report := h.group.ReportDelivery(id, d.message.Type == pb.MsgSnap, err == nil); report != nil {
				h.cancel()
				return
			}
		}
	}
}
func (h *Host) loop() {
	defer h.wg.Done()
	timer := time.NewTicker(h.cfg.Tick)
	defer timer.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-timer.C:
			if err := h.group.Tick(); err != nil {
				log.Printf("[raft_transport] tick failed: %v", err)
				h.cancel()
				return
			}
			if err := h.refreshPeers(); err != nil {
				log.Printf("[raft_transport] peer registry failed: %v", err)
				h.cancel()
				return
			}
			for _, m := range h.group.DrainMessages() {
				h.peerMu.RLock()
				q := h.queues[m.To]
				h.peerMu.RUnlock()
				if q == nil {
					h.group.ReportDelivery(m.To, m.Type == pb.MsgSnap, false)
					continue
				}
				select {
				case q <- delivery{m}:
				default:
					h.group.ReportDelivery(m.To, m.Type == pb.MsgSnap, false)
				}
			}
		}
	}
}

// Barrier on followers asks the observed leader for quorum confirmation, then
// the caller must wait for local materialization to the returned index. A
// partitioned follower cannot treat its cached leader ID as confirmation.
func (h *Host) Barrier(ctx context.Context) (uint64, error) {
	status, err := h.group.Status()
	if err != nil {
		return 0, err
	}
	if status.Lead == h.group.cfg.ID {
		if _, err := h.group.ReadResource(ctx, "runtime_config", "current"); err != nil {
			return 0, err
		}
		// Admission needs only the applied index. Never scan/copy all device and
		// credential resources on every connection or HTTP operation.
		status, err := h.group.Status()
		return status.Applied, err
	}
	if status.Lead == 0 {
		return 0, fmt.Errorf("raft: no leader")
	}
	raw, err := h.call(ctx, status.Lead, "/barrier", nil)
	if err != nil {
		return 0, err
	}
	var res struct{ Index uint64 }
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, err
	}
	return res.Index, nil
}
func (h *Host) Close() error {
	var err error
	h.close.Do(func() {
		h.peerMu.Lock()
		h.closing = true
		h.cancel()
		h.peerMu.Unlock()
		err = h.server.Close()
		if h.healthServer != nil {
			_ = h.healthServer.Close()
		}
		h.wg.Wait()
		h.client.CloseIdleConnections()
	})
	return err
}

// ValidateEndpoint prevents a control-plane request from escaping the opted-in
// loopback test boundary. Production uses stable advertised DNS and peer TLS.
func (h *Host) ValidateEndpoint(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	p, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || p < 1 || p > 65535 || strings.ContainsAny(host, "/?#@") {
		return fmt.Errorf("invalid peer host:port")
	}
	if h.cfg.ClientTLS == nil {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("plaintext peers must be loopback")
		}
	}
	return nil
}

func (h *Host) refreshPeers() error {
	s, err := h.group.Status()
	if err != nil {
		return err
	}
	if s.Applied == h.peerIndex {
		return nil
	}
	index, resources, err := h.group.LocalSnapshot()
	if err != nil {
		return err
	}
	h.peerMu.Lock()
	defer h.peerMu.Unlock()
	if h.closing {
		return nil
	}
	for key, r := range resources["_member"] {
		id, err := strconv.ParseUint(key, 10, 64)
		if err != nil {
			return err
		}
		if r.Deleted {
			delete(h.peers, id)
			continue
		}
		addr := string(r.Value)
		if err := h.ValidateEndpoint(addr); err != nil {
			return err
		}
		h.peers[id] = addr
		if id != h.group.cfg.ID && h.queues[id] == nil {
			q := make(chan delivery, 64) // 只有发现新的peer的时候才会做这一轮的刷新
			h.queues[id] = q
			h.wg.Add(1)
			go h.sender(id, q)
		}
	}
	h.peerIndex = index
	return nil
}

// Done signals a fatal transport/storage loop failure, not ordinary quorum loss.
func (h *Host) Done() <-chan struct{} { return h.ctx.Done() }

// String redacts credentials; useful in startup logs.
func (h *Host) String() string { return "raft host " + strings.TrimSpace(h.cfg.Listen) }
