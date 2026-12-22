package tcplistener

import (
	"Threshold/pkg/dynkey"
	"Threshold/pkg/types"
	"Threshold/server/decision"
	"Threshold/server/fingerprint"
	servernode "Threshold/server/node"
	"Threshold/server/portrait"
	"Threshold/server/router/router_v2"
	"Threshold/server/security"
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================
// 配置与接口
// ============================================================

const (
	defaultMaxConns            = 1000
	defaultMaxPerHost          = 20
	defaultMaxLifetime         = 30 * time.Minute
	defaultMaxIdle             = 5 * time.Minute
	defaultJanitorInterval     = 30 * time.Second
	defaultDialTimeout         = 5 * time.Second
	defaultTLSHandshakeTimeout = 10 * time.Second
	defaultRequestReadTimeout  = 60 * time.Second
	defaultWriteTimeout        = 10 * time.Second
	defaultReadTimeout         = 10 * time.Second
	defaultMaxPayloadSize      = 1 << 20  // 1MB
	defaultMaxResponseSize     = 10 << 20 // 10MB
	defaultRateLimitPerSec     = 100
	defaultRateLimitBurst      = 200
)

type Config struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	CACertFile string `yaml:"ca_cert_file"`

	MaxConns                int           `yaml:"max_conns"`
	BandwidthBytesPerSecond uint64        `yaml:"bandwidth_bytes_per_second"`
	MaxPerHost              int           `yaml:"max_per_host"`
	MaxLifetime             time.Duration `yaml:"max_lifetime"`
	MaxIdle                 time.Duration `yaml:"max_idle"`

	JanitorInterval time.Duration `yaml:"janitor_interval"`

	DialTimeout         time.Duration `yaml:"dial_timeout"`
	TLSHandshakeTimeout time.Duration `yaml:"tls_handshake_timeout"`
	RequestReadTimeout  time.Duration `yaml:"request_read_timeout"`
	WriteTimeout        time.Duration `yaml:"write_timeout"`
	ReadTimeout         time.Duration `yaml:"read_timeout"`

	MaxPayloadSize  int `yaml:"max_payload_size"`
	MaxResponseSize int `yaml:"max_response_size"`

	RateLimitPerSec int64 `yaml:"rate_limit_per_sec"`
	RateLimitBurst  int64 `yaml:"rate_limit_burst"`
}

func (c *Config) ApplyDefaults() {
	if c.MaxConns == 0 {
		c.MaxConns = defaultMaxConns
	}
	if c.MaxPerHost == 0 {
		c.MaxPerHost = defaultMaxPerHost
	}
	if c.MaxLifetime == 0 {
		c.MaxLifetime = defaultMaxLifetime
	}
	if c.MaxIdle == 0 {
		c.MaxIdle = defaultMaxIdle
	}
	if c.JanitorInterval == 0 {
		c.JanitorInterval = defaultJanitorInterval
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = defaultDialTimeout
	}
	if c.TLSHandshakeTimeout == 0 {
		c.TLSHandshakeTimeout = defaultTLSHandshakeTimeout
	}
	if c.RequestReadTimeout == 0 {
		c.RequestReadTimeout = defaultRequestReadTimeout
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = defaultWriteTimeout
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = defaultReadTimeout
	}
	if c.MaxPayloadSize == 0 {
		c.MaxPayloadSize = defaultMaxPayloadSize
	}
	if c.MaxResponseSize == 0 {
		c.MaxResponseSize = defaultMaxResponseSize
	}
	if c.RateLimitPerSec == 0 {
		c.RateLimitPerSec = defaultRateLimitPerSec
	}
	if c.RateLimitBurst == 0 {
		c.RateLimitBurst = defaultRateLimitBurst
	}
}

type FingerMatcher interface {
	Match(fp types.DeviceFingerprint) fingerprint.MatchResult
}

type AlertSender interface {
	PutSimple(deviceUUID string, reason string)
}

type DecisionEvaluator interface {
	Evaluate(ctx *types.ConnectionContext, history []*types.ConnectionSummary, riskLevel types.RiskLevel) *types.Decision
}

type Deps struct {
	// 这个Deps里面本质上其实可以理解为listener往后的插件
	Router   *router_v2.Router
	Engine   DecisionEvaluator
	Portrait *portrait.Store
	Analyzer *decision.AsyncAnalyzer
	Node     *servernode.Node // v3 入口：Region 准入 + Node 共享 SR
	Runtime  security.Runtime // 可选，nil 时走原始转发
	DynKey   *dynkey.Manager  // 可选，nil 时不启用动态密钥
}

// ============================================================
// ConnPool 连接池
// ============================================================

type pooledConn struct {
	conn     net.Conn
	br       *bufio.Reader
	created  time.Time
	lastUsed time.Time
}

type hostPool struct {
	mu    sync.Mutex
	conns []*pooledConn
}

type ConnPool struct {
	mu         sync.RWMutex
	hosts      map[string]*hostPool
	cfg        *Config
	totalConns int32
	stopOnce   sync.Once
	stopCh     chan struct{}
	closed     int32
}

func NewConnPool(cfg *Config) *ConnPool {
	p := &ConnPool{
		hosts:  make(map[string]*hostPool),
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	go p.startJanitor()
	return p
}

func (p *ConnPool) dial(target string) (*pooledConn, error) {
	if atomic.LoadInt32(&p.closed) == 1 {
		return nil, fmt.Errorf("connection pool is closed")
	}
	if atomic.LoadInt32(&p.totalConns) >= int32(p.cfg.MaxConns) {
		return nil, fmt.Errorf("connection pool exhausted (%d/%d)",
			atomic.LoadInt32(&p.totalConns), p.cfg.MaxConns)
	}
	conn, err := net.DialTimeout("tcp", target, p.cfg.DialTimeout)
	if err != nil {
		return nil, err
	}
	atomic.AddInt32(&p.totalConns, 1)
	now := time.Now()
	return &pooledConn{
		conn:     conn,
		br:       bufio.NewReader(conn),
		created:  now,
		lastUsed: now,
	}, nil
}

func (p *ConnPool) Get(target string) (*pooledConn, error) {
	if atomic.LoadInt32(&p.closed) == 1 {
		return nil, fmt.Errorf("connection pool is closed")
	}

	hp := p.getHost(target)
	hp.mu.Lock()

	for len(hp.conns) > 0 {
		pc := hp.conns[len(hp.conns)-1]
		hp.conns = hp.conns[:len(hp.conns)-1]

		if time.Since(pc.created) > p.cfg.MaxLifetime {
			p.closeConn(pc)
			continue
		}
		if p.isAlive(pc) {
			if pc.br.Buffered() > 0 {
				p.closeConn(pc)
			} else {
				pc.lastUsed = time.Now()
				hp.mu.Unlock()
				return pc, nil
			}
		} else {
			p.closeConn(pc)
		}
	}

	pc, err := p.dial(target)
	hp.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return pc, nil
}

func (p *ConnPool) Put(target string, pc *pooledConn) {
	if atomic.LoadInt32(&p.closed) == 1 {
		p.closeConn(pc)
		return
	}

	hp := p.getHost(target)
	hp.mu.Lock()
	defer hp.mu.Unlock()

	if len(hp.conns) >= p.cfg.MaxPerHost {
		p.closeConn(pc)
		return
	}
	pc.lastUsed = time.Now()
	hp.conns = append(hp.conns, pc)
}

func (p *ConnPool) cleanup() {
	p.mu.RLock()
	targets := make([]string, 0, len(p.hosts))
	for t := range p.hosts {
		targets = append(targets, t)
	}
	p.mu.RUnlock()

	for _, target := range targets {
		hp := p.getHost(target)
		hp.mu.Lock()

		alive := hp.conns[:0]
		for _, pc := range hp.conns {
			if time.Since(pc.created) > p.cfg.MaxLifetime ||
				time.Since(pc.lastUsed) > p.cfg.MaxIdle ||
				!p.isAlive(pc) {
				p.closeConn(pc)
				continue
			}
			alive = append(alive, pc)
		}
		for i := len(alive); i < len(hp.conns); i++ {
			hp.conns[i] = nil
		}
		hp.conns = alive

		hp.mu.Unlock()
	}
}

func (p *ConnPool) startJanitor() {
	ticker := time.NewTicker(p.cfg.JanitorInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			p.cleanup()
		case <-p.stopCh:
			return
		}
	}
}

func (p *ConnPool) getHost(target string) *hostPool {
	p.mu.RLock()
	hp, ok := p.hosts[target]
	p.mu.RUnlock()
	if ok {
		return hp
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	hp, ok = p.hosts[target]
	if !ok {
		hp = &hostPool{}
		p.hosts[target] = hp
	}
	return hp
}

func (p *ConnPool) isAlive(pc *pooledConn) bool {
	for attempt := 0; attempt < 2; attempt++ {
		pc.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := pc.br.Peek(1)
		pc.conn.SetReadDeadline(time.Time{})

		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return true
			}
			if attempt == 0 {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			return false
		}
		return false
	}
	return false
}

func (p *ConnPool) closeConn(pc *pooledConn) {
	pc.conn.Close()
	atomic.AddInt32(&p.totalConns, -1)
}

func (p *ConnPool) Close() {
	p.stopOnce.Do(func() {
		atomic.StoreInt32(&p.closed, 1)
		close(p.stopCh)
	})

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, hp := range p.hosts {
		hp.mu.Lock()
		for _, pc := range hp.conns {
			p.closeConn(pc)
		}
		hp.conns = nil
		hp.mu.Unlock()
	}
}

// ============================================================
// Listener
// ============================================================

type Listener struct {
	activity  activityWheel
	cfg       Config
	fp        FingerMatcher
	alert     AlertSender
	deps      Deps
	runtime   security.Runtime // 可选，从 deps 中获取
	executor  *security.OperationExecutor
	pool      *ConnPool       // mTLS 连接池（现有）
	dynPool   *ConnPool       // 动态密钥连接池（新增）
	dynKey    *dynkey.Manager // 动态密钥管理器（新增，可选）
	closeCh   chan struct{}
	closeOnce sync.Once
	readyCh   chan struct{}
	readyOnce sync.Once
	sem       chan struct{}
	wg        sync.WaitGroup
	limiter   *ClientRateLimiter
	mu        sync.Mutex // 保护 cfg/limiter 热加载
	runtimeMu sync.RWMutex

	lifecycleMu sync.Mutex
	ln          net.Listener
	conns       map[net.Conn]struct{}
	closing     bool
}

func New(cfg Config, fp FingerMatcher, alert AlertSender, deps Deps) *Listener {
	cfg.ApplyDefaults()

	l := &Listener{
		cfg:      cfg,
		fp:       fp,
		alert:    alert,
		deps:     deps,
		runtime:  deps.Runtime,
		executor: security.NewOperationExecutor(deps.Runtime),
		pool:     NewConnPool(&cfg),
		closeCh:  make(chan struct{}),
		readyCh:  make(chan struct{}),
		sem:      make(chan struct{}, cfg.MaxConns),
		limiter:  NewClientRateLimiter(cfg.RateLimitPerSec, cfg.RateLimitBurst),
		conns:    make(map[net.Conn]struct{}),
	}

	// 动态密钥：创建专用连接池
	if deps.DynKey != nil {
		l.dynKey = deps.DynKey
		dynCfg := cfg // 复制配置
		if dynCfg.MaxConns > 500 {
			dynCfg.MaxConns = 500
		}
		if dynCfg.MaxPerHost > 10 {
			dynCfg.MaxPerHost = 10
		}
		l.dynPool = NewConnPool(&dynCfg)
		log.Printf("[tcplistener] dynkey pool created (maxConns=%d, maxPerHost=%d)",
			dynCfg.MaxConns, dynCfg.MaxPerHost)
	}

	return l
}

// SetRuntime 动态更新安全运行时（热加载时由外部调用）
func (l *Listener) SetRuntime(rt security.Runtime) {
	l.runtimeMu.Lock()
	l.runtime = rt
	l.executor = security.NewOperationExecutor(rt)
	l.runtimeMu.Unlock()
}

func (l *Listener) getRuntimePath() (security.Runtime, *security.OperationExecutor) {
	l.runtimeMu.RLock()
	defer l.runtimeMu.RUnlock()
	return l.runtime, l.executor
}

func (l *Listener) getRuntime() security.Runtime {
	runtime, _ := l.getRuntimePath()
	return runtime
}

// Ready is closed after the TLS listener has successfully bound its address.
// A Start error can occur before Ready is closed, so callers should wait on
// Ready and the Start result together.
func (l *Listener) Ready() <-chan struct{} {
	return l.readyCh
}

func (l *Listener) registerConn(conn net.Conn) bool {
	l.lifecycleMu.Lock()
	defer l.lifecycleMu.Unlock()
	if l.closing {
		return false
	}
	l.wg.Add(1)
	l.conns[conn] = struct{}{}
	return true
}

func (l *Listener) unregisterConn(conn net.Conn) {
	l.lifecycleMu.Lock()
	delete(l.conns, conn)
	l.lifecycleMu.Unlock()
	l.wg.Done()
}

func (l *Listener) Close() {
	l.closeOnce.Do(func() {
		close(l.closeCh)

		l.lifecycleMu.Lock()
		l.closing = true
		ln := l.ln
		active := make([]net.Conn, 0, len(l.conns))
		for conn := range l.conns {
			active = append(active, conn)
		}
		l.lifecycleMu.Unlock()

		if ln != nil {
			_ = ln.Close()
		}
		for _, conn := range active {
			_ = conn.Close()
		}

		done := make(chan struct{})
		go func() {
			l.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
			log.Printf("[tcplistener] all sessions drained")
		case <-time.After(10 * time.Second):
			log.Printf("[tcplistener] shutdown timeout, forcing close")
		}
		l.pool.Close()
		if l.dynPool != nil {
			l.dynPool.Close()
		}
	})
}

func (l *Listener) Start() error {
	cert, err := tls.LoadX509KeyPair(l.cfg.CertFile, l.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("load TLS cert: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	if l.cfg.CACertFile != "" {
		caCert, err := os.ReadFile(l.cfg.CACertFile)
		if err != nil {
			return fmt.Errorf("load client CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return fmt.Errorf("parse client CA cert %s: no certificates found", l.cfg.CACertFile)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		log.Printf("[tcplistener] client certificate verification enabled (CA=%s)", l.cfg.CACertFile)
	}

	if tlsCfg.ClientAuth == tls.NoClientCert {
		log.Printf("[tcplistener] TLS: one-way (no client cert required)")
	}
	// 这里建立了TLS连接
	ln, err := tls.Listen("tcp", l.cfg.ListenAddr, tlsCfg)
	if err != nil {
		return fmt.Errorf("tls listen on %s: %w", l.cfg.ListenAddr, err)
	}
	// 这是一个corner case
	l.lifecycleMu.Lock()
	if l.closing {
		l.lifecycleMu.Unlock()
		_ = ln.Close()
		return nil
	}
	l.ln = ln
	l.readyOnce.Do(func() { close(l.readyCh) })
	l.lifecycleMu.Unlock()
	stopMeter := make(chan struct{})
	defer close(stopMeter)
	go l.activity.measure(stopMeter)
	// Start 退出时，关闭 listener
	defer func() {
		_ = ln.Close()
		l.lifecycleMu.Lock()
		// 只清理自己的引用
		if l.ln == ln {
			l.ln = nil
		}
		l.lifecycleMu.Unlock()
	}()

	log.Printf("[tcplistener] listening on %s (TLS)", l.cfg.ListenAddr)
	// 建立链接之后传递数据帧
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-l.closeCh:
				log.Printf("[tcplistener] shutting down")
				return nil
			default:
				log.Printf("[tcplistener] accept error: %v", err)
				continue
			}
		}
		// sem 信号量限流 (MaxConns)
		select {
		case l.sem <- struct{}{}:
			// 按照我们之前的设计，我们在listener这一层还有一个连接池
			if !l.registerConn(conn) {
				<-l.sem
				_ = conn.Close()
				continue
			}
			go func(tlsConn *tls.Conn) {
				defer func() {
					<-l.sem
					l.unregisterConn(tlsConn)
				}()
				// 这里为了最大的并行性能，所以对每一个连接的handle都会单独开一个线程去处理
				l.handle(tlsConn)
			}(conn.(*tls.Conn))
		default:
			conn.Close()
			log.Printf("[tcplistener] connection rejected: at capacity")
		}
	}
}

// ============================================================
// handle
// ============================================================

// Mode3 握手协议版本与数据面语义
//
// Listener 支持三种握手版本，对应两种完全不同的数据面模型：
//
// ┌────────┬──────────────────────────────────────────────────
// │ 版本   │ 语义
// ├────────┼────────────────────────────────────────────────────
// │ v1     │ 基础握手（mTLS）。适用于 HTTP 等请求-响应协议。
// │        │ 一个 TLS 连接内循环处理多个请求帧，每帧对应一条完整请求。
// │        │ 服务端解析应用层协议（HTTP Host/Path/Header），执行路由、
// │        │ 跨应用白名单、字段过滤，再转发到后端并读取完整响应。
// │        │ 适用场景：客户端需要 HTTP 级别安全策略（Header 注入、
// │        │ Cookie 隔离、跨应用授权）。
// ├────────┼─────────────────────────────────────────────────────
// │ v2     │ v1 + 动态密钥认证。数据面语义与 v1 完全相同，
// │        │ 仅在握手阶段增加 HMAC 时间窗口令牌验证。
// │        │ 适用场景：设备无法持有长期证书，需要前向安全的短期密钥。
// ├────────┼────────────────────────────────────────────────────
// │ v3     │ Stream V1 能力协商。握手阶段完成认证、指纹、Region 准入
// │        │ 和目标路由后，进入全双工 TCP 字节流转发。
// │        │ 一帧只是一块有序字节，不代表完整请求。服务端不解析应用层
// │        │ 协议，不执行 Header/Cookie 过滤，不做跨应用授权。
// │        │ 一个 TLS 会话严格绑定一个目标 TCP 连接，不复用连接池。
// │        │ 适用场景：Redis/MySQL/自定义 RPC 等非 HTTP 协议，
// │        │ 或需要 HTTP keep-alive、服务端推送、pipeline 等长连接语义。
// └────────┴────────────────────────────────────────────────────
//
// 选择：
//   - 需要 HTTP L7 安全策略（Header 注入、跨应用白名单、字段过滤） → 用 v1/v2
//   - 非 HTTP 协议（Redis、MySQL、gRPC 等）                        → 用 v3
//   - HTTP 但需要 keep-alive / 服务端推送 / 大文件流式传输         → 用 v3
//   - 设备无法持有长期证书                                         → 用 v2 或 v3+DynKey
//
// v3 的安全边界：
//   Stream V1 只在连接建立时做一次性安全决策（认证 + 指纹 + 路由），
//   连接建立后的业务字节是透明转发的。L7 级别的安全策略需要后续的
//   流式协议解析器才能恢复，在此之前 v3 不提供 HTTP/Cookie/Redis
//   命令级别的检查。

func (l *Listener) handle(conn *tls.Conn) {
	defer conn.Close()
	// 这个位置我们将持有的连接下放到每一个线程里面
	conn.SetDeadline(time.Now().Add(l.cfg.TLSHandshakeTimeout))
	//  在线程内才真正开始进行Handshake的处理
	if err := conn.Handshake(); err != nil {
		log.Printf("[tcplistener] TLS handshake failed: %v", err)
		return
	}
	remote := conn.RemoteAddr().String()

	raw, err := readFrame(conn, l.cfg.MaxPayloadSize)
	if err != nil {
		log.Printf("[tcplistener] read handshake: %v", err)
		writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	conn.SetDeadline(time.Time{})

	if isStreamV3Handshake(raw) {
		// 将V3的握手包转移一下
		l.handleStreamV1(conn, remote, raw)
		return
	}

	// 解析握手包（自动识别 v1/v2）
	hs, err := parseHandshakeExtended(raw)
	if err != nil {
		log.Printf("[tcplistener] parse handshake: %v", err)
		writeRespFrame(conn, StatusBlocked, nil)
		return
	}

	log.Printf("[tcplistener] handshake: uuid=%s target=%s version=%d auth=%s",
		hs.UUID, hs.Target, hs.Version, authModeStr(hs.AuthMode))

	// ── 动态密钥验证（v2 握手包） ──
	if hs.Version == VersionV2 && hs.AuthMode == AuthModeDynKey {
		if l.dynKey == nil {
			log.Printf("[tcplistener] dynkey not enabled, rejecting uuid=%s", hs.UUID)
			writeRespFrame(conn, StatusAuthFailed, nil)
			if l.alert != nil {
				l.alert.PutSimple(hs.UUID, "dynamic key not enabled on server")
			}
			return
		}
		if !l.dynKey.Verify(hs.UUID, hs.Nonce, hs.Token) {
			log.Printf("[tcplistener] DYNKEY REJECTED uuid=%s", hs.UUID)
			writeRespFrame(conn, StatusAuthFailed, nil)
			if l.alert != nil {
				l.alert.PutSimple(hs.UUID, "dynamic key verification failed")
			}
			return
		}
		log.Printf("[tcplistener] dynkey verified uuid=%s bucket=%d",
			hs.UUID, l.dynKey.CurrentBucket())
	}

	// ── 指纹匹配（不变） ──
	if l.deps.Node != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		err := l.deps.Node.SyncPolicy(ctx)
		cancel()
		if err != nil {
			log.Printf("[tcplistener] cluster policy unavailable: %v", err)
			writeRespFrame(conn, StatusBlocked, nil)
			return
		}
	}
	if l.fp != nil {
		host, _, _ := net.SplitHostPort(remote)
		fp := types.DeviceFingerprint{
			UUID:     strPtr(hs.UUID),
			OS:       strPtr("linux"),
			IP:       strPtr(host),
			Port:     nil,
			Protocol: nil,
			Reserved: nil,
		}
		result := l.fp.Match(fp)

		if !result.Matched {
			log.Printf("[tcplistener] FINGERPRINT REJECTED uuid=%s ip=%s", hs.UUID, host)
			writeRespFrame(conn, StatusBlocked, nil)
			if l.alert != nil {
				l.alert.PutSimple(hs.UUID, "mode3 fingerprint mismatch")
			}
			return
		}
		if len(result.AuditDiffs) > 0 {
			for _, d := range result.AuditDiffs {
				log.Printf("[AUDIT] UUID=%s %s drift: %s → %s (path=%s)",
					string(*fp.UUID), d.Dimension,
					d.Registered, d.Actual, result.MatchPath)
			}
		}
	}
	if l.deps.Portrait != nil && l.deps.Portrait.IsBlacklisted(hs.UUID) {
		log.Printf("[tcplistener] administratively blacklisted: uuid=%s", hs.UUID)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	if posture, blocked := l.deps.Analyzer.Blocked(hs.UUID, hs.UUID); blocked {
		log.Printf("[tcplistener] portrait posture blocked: uuid=%s rule=%s", hs.UUID, posture.RuleID)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}

	// 发送握手响应，在所有的密钥和证书验证结束之后我们在这里才正式的进入后面的更深一层的处理中
	conn.SetWriteDeadline(time.Now().Add(l.cfg.WriteTimeout))
	if err := writeRespFrame(conn, StatusOK, nil); err != nil {
		return
	}
	conn.SetWriteDeadline(time.Time{})

	connID := fmt.Sprintf("%s-%s-%d", authModeStr(hs.AuthMode), hs.UUID, time.Now().UnixNano())
	log.Printf("[tcplistener] session: connID=%s uuid=%s → %s", connID, hs.UUID, hs.Target)
	remoteIP, _, _ := net.SplitHostPort(remote)
	portraitCtx := &types.ConnectionContext{
		ConnectionID: connID,
		// Legacy Mode3 does not carry a separate user identity. Device UUID is
		// therefore the stable portrait subject for this compatibility path.
		UserID:      hs.UUID,
		DeviceUUID:  hs.UUID,
		ConnectedAt: time.Now(),
		IP:          remoteIP,
		Protocol:    "legacy",
		TargetAddr:  hs.Target,
	}
	if l.deps.Portrait != nil {
		defer func() {
			if l.deps.Analyzer != nil {
				l.deps.Analyzer.ObserveConnectionClosed(portraitCtx)
				return
			}
			summary, recordErr := l.deps.Portrait.RecordConnection(portraitCtx)
			if recordErr != nil {
				log.Printf("[tcplistener] portrait close failed connID=%s: %v", connID, recordErr)
			} else if observer, ok := l.deps.Engine.(decision.ConnectionObserver); ok {
				observer.ObserveConnection(summary)
			}
		}()
	}

	legacyActivity := &activity{wheel: &l.activity}
	defer legacyActivity.close()
	for {
		conn.SetReadDeadline(time.Now().Add(l.cfg.RequestReadTimeout))
		reqData, err := readFrame(conn, l.cfg.MaxPayloadSize)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			log.Printf("[tcplistener] session end: connID=%s err=%v", connID, err)
			return
		}

		if len(reqData) > 0 {
			legacyActivity.touch(activityTick())
		}
		if !l.allowDevice(hs.UUID) {
			log.Printf("[tcplistener] rate limited: uuid=%s", hs.UUID)
			writeRespFrame(conn, StatusLimited, nil)
			continue
		}

		l.secureRoute(conn, portraitCtx, connID, hs.UUID, hs.Target, remote, reqData, hs.AuthMode)
	}
}

// secureRoute 是 Legacy v1/v2 数据面的单次请求处理入口。
//
// 两条路径都会真实连接后端、发送请求、读取完整响应后返回给客户端：
//
//	有 SR (rt.Process): 完整安全链路
//	  协议检测 → 路由解析 → 白名单/字段过滤 → 连接后端 → 转发 → 读响应 → 响应过滤
//	  返回的 ForwardResponse.Payload 就是后端的真实响应（经过字段过滤后的）。
//
//	无 SR (forwardWithPool): 直连后端
//	  不做协议解析，不做过滤，原始字节转发。
//
// 两条路径的共同点：都由 Listener 完成「读请求帧 → 处理 → 写响应帧」的完整往返，
// 客户端收到的 StatusOK + Payload 就是一次完整的后端应答。
func (l *Listener) secureRoute(conn *tls.Conn, portraitCtx *types.ConnectionContext, connID, deviceUUID, target, remote string, reqData []byte, authMode byte) {
	if l.deps.Portrait != nil && l.deps.Portrait.IsBlacklisted(portraitCtx.DeviceUUID) {
		log.Printf("[tcplistener] existing session administratively blacklisted: connID=%s", connID)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	if posture, blocked := l.deps.Analyzer.Blocked(portraitCtx.UserID, portraitCtx.DeviceUUID); blocked {
		log.Printf("[tcplistener] existing session blocked by portrait posture: connID=%s rule=%s", connID, posture.RuleID)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	// Legacy v1/v2 frames represent complete operations. Only successfully
	// parsed HTTP requests enter the L7 portrait engine; opaque payloads retain
	// their existing connection/runtime security instead of being mislabeled.
	if l.deps.Analyzer != nil && portraitCtx != nil {
		parsed, parseErr := types.ParseProxyRequest(connID, deviceUUID, portraitCtx.UserID, time.Now().UnixMilli(), reqData)
		if parseErr == nil {
			parsed.TargetAddr = target
			portraitCtx.RecordEvent(parsed.OpKey)
			riskLevel := classifyLegacyPortraitRisk(parsed)
			if l.deps.Router != nil {
				riskLevel = l.deps.Router.Classify(parsed)
			}
			l.deps.Analyzer.ObserveOperation(portraitCtx, parsed, riskLevel)
		}
	}
	if rt, executor := l.getRuntimePath(); rt != nil {
		// Mode3 Legacy 与 Mode2 从这里开始使用完全相同的业务执行入口。
		result := executor.Execute(&security.ForwardRequest{
			ConnID:     connID,
			DeviceUUID: deviceUUID,
			Target:     target,
			RawPayload: reqData,
		})
		switch result.Status {
		case security.OperationOK:
			l.writeLegacyResult(conn, reqData, result.Payload)
		case security.OperationDenied:
			log.Printf("[tcplistener] runtime denied: %v", result.Err)
			_ = writeRespFrame(conn, StatusBlocked, nil)
		default:
			log.Printf("[tcplistener] runtime failed: %v", result.Err)
			_ = writeRespFrame(conn, StatusError, nil)
		}
	} else {
		// 这里就是在没有runtime的场景下直连后端了
		l.forwardWithPool(conn, target, reqData, authMode)
	}
}

func classifyLegacyPortraitRisk(parsed *types.ParsedRequest) types.RiskLevel {
	switch parsed.Method {
	case "GET", "HEAD", "OPTIONS":
		return types.L0
	case "DELETE":
		return types.L2
	default:
		return types.L1
	}
}

func isStreamV3Handshake(raw []byte) bool {
	return len(raw) >= 3 && raw[0] == Magic0 && raw[1] == Magic1 && raw[2] == VersionV3
}

// handleStreamV1 是 Stream Handshake V3 的生产入口。固定顺序为：解析与
// 能力协商 → 认证 → Node/Region/SR 准入 → 限流 → 目标 Dial → 返回 OK →
// 启动双向 StreamSession。任何前置步骤失败都不得连接目标地址。
func (l *Listener) handleStreamV1(conn *tls.Conn, remote string, raw []byte) {
	hs, err := parseHandshakeV3(raw)
	if err != nil {
		log.Printf("[tcplistener] parse v3 handshake: %v", err)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}

	negotiation, err := negotiateStreamV1(hs, SupportedStreamCapabilities, uint32(l.cfg.MaxPayloadSize))
	if err != nil {
		log.Printf("[tcplistener] v3 capability negotiation rejected uuid=%s: %v", hs.UUID, err)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	log.Printf("[tcplistener] v3 capability negotiation accepted: uuid=%s target=%s auth=%s required=0x%08x optional=0x%08x selected=0x%08x max_chunk=%d",
		hs.UUID, hs.Target, authModeStr(hs.AuthMode), uint32(hs.RequiredCapabilities),
		uint32(hs.OptionalCapabilities), uint32(negotiation.SelectedCapabilities), negotiation.MaxChunkSize)
	if err := l.authenticateStream(conn, hs); err != nil {
		log.Printf("[tcplistener] v3 authentication rejected uuid=%s: %v", hs.UUID, err)
		_ = writeRespFrame(conn, StatusAuthFailed, nil)
		if l.alert != nil {
			l.alert.PutSimple(hs.UUID, err.Error())
		}
		return
	}
	if l.deps.Portrait != nil && l.deps.Portrait.IsBlacklisted(hs.UUID) {
		log.Printf("[tcplistener] v3 administratively blacklisted: uuid=%s", hs.UUID)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	if posture, blocked := l.deps.Analyzer.Blocked(hs.UUID, hs.UUID); blocked {
		log.Printf("[tcplistener] v3 portrait posture blocked: uuid=%s rule=%s", hs.UUID, posture.RuleID)
		_ = writeRespFrame(conn, StatusBlocked, nil)
		return
	}
	log.Printf("[tcplistener] v3 authentication accepted: uuid=%s auth=%s remote=%s",
		hs.UUID, authModeStr(hs.AuthMode), remote)

	connID := fmt.Sprintf("stream-%s-%s-%d", authModeStr(hs.AuthMode), hs.UUID, time.Now().UnixNano())
	target := ""
	appID := ""
	var regionLog string
	if l.deps.Node != nil {
		// 生产装配必须走 Node，使 Region 指纹准入严格发生在 SR 路由之前。
		// Fingerprint 从已完成 TLS 的连接身份构造，不接受客户端额外提交 IP。
		fp, err := streamFingerprint(hs.UUID, remote)
		if err != nil {
			log.Printf("[tcplistener] v3 invalid remote identity uuid=%s: %v", hs.UUID, err)
			_ = writeRespFrame(conn, StatusBlocked, nil)
			return
		}
		plan, err := l.deps.Node.AuthorizeStream(context.Background(), servernode.StreamRequest{
			ConnID:      connID,
			DeviceUUID:  hs.UUID,
			Target:      hs.Target,
			Fingerprint: fp,
		})
		if err != nil {
			if errors.Is(err, servernode.ErrFingerprintRejected) {
				log.Printf("[tcplistener] FINGERPRINT REJECTED uuid=%s: %v", hs.UUID, err)
				if l.alert != nil {
					l.alert.PutSimple(hs.UUID, "mode3 fingerprint mismatch")
				}
			} else {
				log.Printf("[tcplistener] v3 node authorization rejected uuid=%s target=%s: %v", hs.UUID, hs.Target, err)
			}
			_ = writeRespFrame(conn, StatusBlocked, nil)
			return
		}
		for _, diff := range plan.Match.AuditDiffs {
			log.Printf("[AUDIT] UUID=%s %s drift: %s → %s (path=%s)", hs.UUID, diff.Dimension, diff.Registered, diff.Actual, plan.Match.MatchPath)
		}
		target = plan.Target
		appID = plan.AppID
		regionLog = fmt.Sprintf(" region=%d epoch=%d slot=%d", plan.Route.Descriptor.RegionID, plan.Route.Descriptor.Epoch, plan.Route.Slot)
		log.Printf("[tcplistener] v3 node authorization accepted: connID=%s node_id=%s uuid=%s region=%d epoch=%d slot=%d app=%s target=%s",
			connID, l.deps.Node.ID(), hs.UUID, plan.Route.Descriptor.RegionID,
			plan.Route.Descriptor.Epoch, plan.Route.Slot, appID, target)
	} else {
		// 仅保留给聚焦 Listener 的旧测试/嵌入式装配；主程序始终注入 Node。
		if !l.matchFingerprint(hs.UUID, remote) {
			_ = writeRespFrame(conn, StatusBlocked, nil)
			return
		}
	}
	if !l.allowDevice(hs.UUID) {
		log.Printf("[tcplistener] v3 rate limited uuid=%s", hs.UUID)
		_ = writeRespFrame(conn, StatusLimited, nil)
		return
	}
	if l.deps.Node == nil {
		// 与上面的兼容分支配套；生产路径已由 Node 返回不可变 StreamPlan。
		target, appID, err = l.planStream(connID, hs.UUID, hs.Target)
		if err != nil {
			log.Printf("[tcplistener] v3 route rejected uuid=%s target=%s: %v", hs.UUID, hs.Target, err)
			_ = writeRespFrame(conn, StatusBlocked, nil)
			return
		}
	}

	// 一次 StreamSession 对应一个专属目标 TCP 连接，不能复用空闲连接；
	// 但连接必须由 Runtime 的统一 Sender 创建，以复用 App 后端校验、
	// source binding 和拨号预算，不能在 Listener 内形成第二套发送层。
	dialStarted := time.Now()
	var upstream net.Conn
	if runtime := l.getRuntime(); runtime != nil {
		dialer, ok := runtime.(security.StreamDialer)
		if !ok {
			log.Printf("[tcplistener] v3 runtime has no shared stream sender: connID=%s", connID)
			_ = writeRespFrame(conn, StatusError, nil)
			return
		}
		upstream, err = dialer.DialStream(appID, target, l.cfg.DialTimeout)
	} else {
		// 仅用于显式关闭 Security Runtime 的兼容装配。
		upstream, err = net.DialTimeout("tcp", target, l.cfg.DialTimeout)
	}
	if err != nil {
		log.Printf("[tcplistener] v3 target dial failed: connID=%s uuid=%s target=%s duration=%s err=%v",
			connID, hs.UUID, target, time.Since(dialStarted), err)
		_ = writeRespFrame(conn, StatusError, nil)
		return
	}
	log.Printf("[tcplistener] v3 target dial connected: connID=%s uuid=%s target=%s duration=%s",
		connID, hs.UUID, target, time.Since(dialStarted))

	payload, err := marshalStreamNegotiation(*negotiation)
	if err != nil {
		_ = upstream.Close()
		log.Printf("[tcplistener] v3 negotiation encode failed: %v", err)
		_ = writeRespFrame(conn, StatusError, nil)
		return
	}
	// 必须在目标连接和协商响应均准备好以后才能返回 OK；否则客户端会把
	// 一个实际未建立的代理连接误判为可用 socket。
	conn.SetWriteDeadline(time.Now().Add(l.cfg.WriteTimeout))
	if err := writeRespFrame(conn, StatusOK, payload); err != nil {
		_ = upstream.Close()
		return
	}
	conn.SetWriteDeadline(time.Time{})

	session, err := NewStreamSession(conn, upstream, StreamSessionConfig{
		MaxChunkSize: uint32ToInt(negotiation.MaxChunkSize),
		ErrorDetail:  negotiation.SelectedCapabilities&CapabilityErrorDetail != 0,
		StallTimeout: l.cfg.WriteTimeout,
	})
	if err != nil {
		_ = upstream.Close()
		log.Printf("[tcplistener] v3 session init failed: %v", err)
		return
	}
	log.Printf("[tcplistener] stream session: connID=%s uuid=%s app=%s target=%s%s", connID, hs.UUID, appID, target, regionLog)
	session.activity = &activity{wheel: &l.activity}
	defer session.activity.close()
	sessionStarted := time.Now()
	if err := session.Run(context.Background()); err != nil {
		log.Printf("[tcplistener] stream session end: connID=%s uuid=%s target=%s duration=%s result=error err=%v",
			connID, hs.UUID, target, time.Since(sessionStarted), err)
	} else {
		log.Printf("[tcplistener] stream session end: connID=%s uuid=%s target=%s duration=%s result=closed",
			connID, hs.UUID, target, time.Since(sessionStarted))
	}
}

// streamFingerprint 从 TLS 连接的远端地址构建设备现场指纹。远端地址无法
// 解析时 fail-closed，不能用空 IP 绕过 Region 的指纹策略。
func streamFingerprint(deviceUUID, remote string) (types.DeviceFingerprint, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return types.DeviceFingerprint{}, fmt.Errorf("split remote address %q: %w", remote, err)
	}
	return types.DeviceFingerprint{UUID: strPtr(deviceUUID), OS: strPtr("linux"), IP: strPtr(host)}, nil
}

// authenticateStream 验证 v3 声明的认证材料。mTLS 还会把证书 CN 与 UUID
// 绑定；逐设备权威 AuthMode 的比对尚未接入，详见协议边界文档。
func (l *Listener) authenticateStream(conn *tls.Conn, hs *HandshakeV3) error {
	switch hs.AuthMode {
	case AuthModeDynKey:
		if l.dynKey == nil {
			return fmt.Errorf("dynamic key not enabled on server")
		}
		if !l.dynKey.Verify(hs.UUID, hs.Nonce, hs.Token) {
			return fmt.Errorf("dynamic key verification failed")
		}
		return nil
	case AuthModeMTLS:
		if l.cfg.CACertFile == "" {
			return fmt.Errorf("mTLS requires a configured client CA")
		}
		state := conn.ConnectionState()
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return fmt.Errorf("verified client certificate required")
		}
		if identity := state.PeerCertificates[0].Subject.CommonName; identity != hs.UUID {
			return fmt.Errorf("client certificate identity %q does not match uuid %q", identity, hs.UUID)
		}
		return nil
	default:
		return fmt.Errorf("unsupported auth mode %d", hs.AuthMode)
	}
}

func (l *Listener) matchFingerprint(deviceUUID, remote string) bool {
	if l.fp == nil {
		return true
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		log.Printf("[tcplistener] invalid remote address uuid=%s remote=%s: %v", deviceUUID, remote, err)
		return false
	}
	fp := types.DeviceFingerprint{
		UUID: strPtr(deviceUUID),
		OS:   strPtr("linux"),
		IP:   strPtr(host),
	}
	result := l.fp.Match(fp)
	if !result.Matched {
		log.Printf("[tcplistener] FINGERPRINT REJECTED uuid=%s ip=%s", deviceUUID, host)
		if l.alert != nil {
			l.alert.PutSimple(deviceUUID, "mode3 fingerprint mismatch")
		}
		return false
	}
	for _, d := range result.AuditDiffs {
		log.Printf("[AUDIT] UUID=%s %s drift: %s → %s (path=%s)", deviceUUID, d.Dimension, d.Registered, d.Actual, result.MatchPath)
	}
	return true
}

func (l *Listener) allowDevice(deviceUUID string) bool {
	l.mu.Lock()
	limiter := l.limiter
	l.mu.Unlock()
	return limiter == nil || limiter.Allow(deviceUUID)
}

func (l *Listener) planStream(connID, deviceUUID, target string) (string, string, error) {
	rt := l.getRuntime()
	if rt == nil {
		return target, "direct", nil
	}
	planner, ok := rt.(security.StreamPlanner)
	if !ok {
		return "", "", fmt.Errorf("configured security runtime does not support Stream V1 planning")
	}
	plan, err := planner.PlanStream(&security.StreamRequest{
		ConnID:     connID,
		DeviceUUID: deviceUUID,
		Target:     target,
	})
	if err != nil {
		return "", "", err
	}
	if plan == nil || plan.Target == "" {
		return "", "", fmt.Errorf("security runtime returned an empty stream plan")
	}
	return plan.Target, plan.AppID, nil
}

func uint32ToInt(value uint32) int {
	return int(value)
}

// isSecurityDeny 判断是否为安全策略拒绝（vs 网络/上游错误）
// ============================================================
// 双连接池路由
// ============================================================

func (l *Listener) getPool(authMode byte) *ConnPool {
	if authMode == AuthModeDynKey && l.dynPool != nil {
		return l.dynPool
	}
	return l.pool
}

// ============================================================
// forwardWithPool: 通用 TCP 转发
// ============================================================

func (l *Listener) forwardWithPool(conn *tls.Conn, target string, reqData []byte, authMode byte) {
	respBytes, err := l.doRoundTrip(target, reqData, authMode)
	if err != nil {
		log.Printf("[tcplistener] roundtrip %s: %v", target, err)
		writeRespFrame(conn, StatusError, nil)
		return
	}

	l.writeLegacyResult(conn, reqData, respBytes)
}

func (l *Listener) writeLegacyResult(conn *tls.Conn, req, resp []byte) {
	l.activity.bytes.Add(uint64(len(req)))
	if writeRespFrame(conn, StatusOK, resp) == nil {
		l.activity.bytes.Add(uint64(len(resp)))
	}
}

// doRoundTrip: 通用 TCP 请求-响应转发
// 不假设任何应用层协议，纯原始字节转发
//
// 流程:
//  1. dial 到后端
//  2. 写入 reqData
//  3. 读取响应（受 ReadTimeout + MaxResponseSize 约束）
//  4. 关闭后端连接
//
// 关闭连接而非复用的原因：
//
//	大多数 request-response 协议（Redis RESP, MySQL, 自定义 RPC）
//	服务端在发送完整响应后关闭连接或进入新状态。
//	在不解析应用层协议的前提下，无法安全判断「响应已完整且连接可复用」。
//	每次请求新建连接是最安全的选择。DialTimeout 默认 5s，开销可接受。
func (l *Listener) doRoundTrip(target string, reqData []byte, authMode byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", target, l.cfg.DialTimeout)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", target, err)
	}
	defer conn.Close()

	// 写请求
	conn.SetWriteDeadline(time.Now().Add(l.cfg.WriteTimeout))
	if _, err := conn.Write(reqData); err != nil {
		return nil, fmt.Errorf("write to %s: %w", target, err)
	}

	// half-close: 关闭写端，通知后端「请求已发完，可以回了」
	// 这是通用 TCP request-response 的正确语义：
	// - Redis/MySQL/自定义 RPC 后端读到 EOF 后开始处理并响应
	// - 不影响读端，响应数据仍可正常接收
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}

	// 读响应：原始字节，不解析协议
	conn.SetReadDeadline(time.Now().Add(l.cfg.ReadTimeout))
	resp, err := io.ReadAll(io.LimitReader(conn, int64(l.cfg.MaxResponseSize+1)))
	if err != nil && len(resp) == 0 {
		return nil, fmt.Errorf("read from %s: %w", target, err)
	}

	if len(resp) > l.cfg.MaxResponseSize {
		return nil, fmt.Errorf("response too large: %d bytes (limit %d)", len(resp), l.cfg.MaxResponseSize)
	}
	if len(resp) == 0 {
		return nil, fmt.Errorf("empty response from %s", target)
	}

	return resp, nil
}

func strPtr(s string) *string {
	return &s
}

// ============================================================
// Reload 支持
// ============================================================

// ListenerReloadConfig 热加载配置
type ListenerReloadConfig struct {
	// 动态密钥参数
	DynKeyRotation  *int `yaml:"dyn_key_rotation_seconds"`
	DynKeyTolerance *int `yaml:"dyn_key_tolerance_buckets"`

	// 限流参数
	RateLimitPerSec *int64 `yaml:"rate_limit_per_sec"`
	RateLimitBurst  *int64 `yaml:"rate_limit_burst"`
}

// Reload 热加载 Listener 参数
// 注意：连接池大小变更需要重建池（不在热加载范围内）
func (l *Listener) Reload(cfg ListenerReloadConfig) error {
	// 动态密钥参数
	if l.dynKey != nil {
		if cfg.DynKeyRotation != nil || cfg.DynKeyTolerance != nil {
			dynCfg := dynkey.DynKeyReloadConfig{}
			if cfg.DynKeyRotation != nil {
				dynCfg.RotationSeconds = cfg.DynKeyRotation
			}
			if cfg.DynKeyTolerance != nil {
				dynCfg.ToleranceBuckets = cfg.DynKeyTolerance
			}
			if err := l.dynKey.Reload(dynCfg); err != nil {
				return fmt.Errorf("dynkey reload: %w", err)
			}
			log.Printf("[tcplistener] dynkey reloaded: rotation=%ds tolerance=%d",
				l.dynKey.RotationSeconds(), l.dynKey.ToleranceBuckets())
		}
	}

	// 限流参数
	if cfg.RateLimitPerSec != nil || cfg.RateLimitBurst != nil {
		l.mu.Lock()
		if cfg.RateLimitPerSec != nil {
			l.cfg.RateLimitPerSec = *cfg.RateLimitPerSec
		}
		if cfg.RateLimitBurst != nil {
			l.cfg.RateLimitBurst = *cfg.RateLimitBurst
		}
		l.limiter = NewClientRateLimiter(l.cfg.RateLimitPerSec, l.cfg.RateLimitBurst)
		perSec := l.cfg.RateLimitPerSec
		burst := l.cfg.RateLimitBurst
		l.mu.Unlock()
		log.Printf("[tcplistener] rate limiter reloaded: per_sec=%d burst=%d",
			perSec, burst)
	}

	return nil
}

// ReloadFromInterface 实现 reload.Reloadable 接口
func (l *Listener) ReloadFromInterface(cfg interface{}) error {
	if cfg == nil {
		return nil
	}
	lCfg, ok := cfg.(ListenerReloadConfig)
	if !ok {
		return fmt.Errorf("tcplistener: invalid config type %T", cfg)
	}
	return l.Reload(lCfg)
}

// ReloadName 实现 reload.Reloadable 接口
func (l *Listener) ReloadName() string { return "tcplistener" }
