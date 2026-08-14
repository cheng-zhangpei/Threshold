package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/sagedomain"
	"Threshold/server/security/upstream"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"path"
	"sync"
	"time"
)

const maxBodySize = 1 << 20 // 1MB: HTTP body 大小上限

// sageDecisionTimeout is the per-request budget for the full SAGE
// Decide → Commit/Abort round-trip.  The SAGE sidecar applies its own
// per-RPC timeout; this outer deadline prevents a stuck sidecar from
// holding the HTTP adapter mutex indefinitely.
const sageDecisionTimeout = 5 * time.Second

type HTTPAdapter struct {
	router    *upstream.Router
	pools     *upstream.PoolManager
	injector  *identity.Injector
	whitelist *authz.Whitelist
	scrubber  *filter.Scrubber
	tokenMgr  *authz.TokenManager
	sage      *sagedomain.Resolver
	enforcer  sagedomain.Enforcer
}

func NewHTTPAdapter(
	router *upstream.Router,
	pools *upstream.PoolManager,
	injector *identity.Injector,
	whitelist *authz.Whitelist,
	scrubber *filter.Scrubber,
	tokenMgr *authz.TokenManager,
) *HTTPAdapter {
	return &HTTPAdapter{
		router:    router,
		pools:     pools,
		injector:  injector,
		whitelist: whitelist,
		scrubber:  scrubber,
		tokenMgr:  tokenMgr,
	}
}

// WithSAGE installs the already-validated domain resolver and its transactional
// enforcer. Keeping this explicit prevents accidental partial data-path setup.
func (a *HTTPAdapter) WithSAGE(resolver *sagedomain.Resolver, enforcer sagedomain.Enforcer) *HTTPAdapter {
	a.sage, a.enforcer = resolver, enforcer
	return a
}

func (a *HTTPAdapter) Name() string { return "http" }

func (a *HTTPAdapter) Detect(payload []byte) bool {
	return DetectProtocol(payload) == ProtocolHTTP
}

func (a *HTTPAdapter) Handle(req *ForwardRequest) *ForwardResponse {
	parsed, err := parseHTTP(req.RawPayload)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("parse HTTP: %w", err)}
	}

	// ========================================================
	// Phase 1: 双向路由解析
	// ========================================================
	// sourceApp: 握手包 Target 确定（可信，设备原本要连的应用）
	// destApp:   HTTP Host+Path 确定（请求实际要到达的应用）
	var sourceApp, destApp *upstream.AppConfig

	if req.Target != "" {
		sourceApp, _ = a.router.ResolveByTarget(req.Target)
	}
	destApp, err = a.router.Resolve(parsed.Host, parsed.Path)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("route: %w", err)}
	}

	// 同应用请求: source 和 dest 相同，或 source 未确定
	// 跨应用请求: source 和 dest 不同
	isCrossApp := sourceApp != nil && sourceApp.ID != destApp.ID

	// ========================================================
	// Phase 2: 白名单 + 字段过滤（并行）
	// ========================================================
	type authzResult struct {
		allowed bool
	}
	type scrubResult struct {
		headers map[string]string
	}

	authzCh := make(chan authzResult, 1)
	scrubCh := make(chan scrubResult, 1)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		// 只要是跨应用，需要检查是否处于当前应用层的白名单中
		if isCrossApp {
			// 跨应用: from=sourceApp, to=destApp
			allowed, tokenTTL := a.whitelist.Check(sourceApp.ID, destApp.ID, parsed.Path, parsed.Method)
			if allowed && tokenTTL != "" {
				// 白名单要求 Token 校验
				allowed = a.validateCrossAppToken(parsed.Headers, sourceApp.ID, destApp.ID, parsed.Path, parsed.Method)
			}
			authzCh <- authzResult{allowed: allowed}
		} else {
			// 同应用: 默认允许
			authzCh <- authzResult{allowed: true}
		}
	}()
	// 并发对Header中的敏感数据进行过滤
	go func() {
		defer wg.Done()
		filtered := a.scrubber.ScrubRequest(parsed.Headers, destApp.ID)
		scrubCh <- scrubResult{headers: filtered}
	}()

	wg.Wait()
	close(authzCh)
	close(scrubCh)

	// reduce
	authzRes := <-authzCh
	if !authzRes.allowed {
		srcID := "unknown"
		if sourceApp != nil {
			srcID = sourceApp.ID
		}
		return &ForwardResponse{Err: fmt.Errorf("cross-app denied: %s → %s", srcID, destApp.ID)}
	}

	// Phase 2.5: resolve a real HTTP request to an action declared in an active
	// SAGE domain. SR authorization is necessary but does not bypass this
	// pre-effect decision point.
	var sageToken *sagedomain.DecisionToken
	var sageCommitMode sagedomain.CommitMode
	var sageCtx context.Context
	var sageCancel context.CancelFunc
	if a.sage != nil {
		sageCtx, sageCancel = context.WithTimeout(context.Background(), sageDecisionTimeout)
		defer sageCancel()

		match, resolveErr := a.sage.Resolve(sagedomain.Request{AppID: destApp.ID, Method: parsed.Method, Path: parsed.Path, Body: parsed.Body})
		if resolveErr != nil {
			return &ForwardResponse{Err: fmt.Errorf("SAGE resolve: %w", resolveErr)}
		}
		switch match.Outcome {
		case sagedomain.OutcomeBypass:
		case sagedomain.OutcomeUnmodeled, sagedomain.OutcomeStale:
			return &ForwardResponse{Err: fmt.Errorf("SAGE deny: %s: %s", match.Outcome, match.Reason)}
		case sagedomain.OutcomeMatched:
			if a.enforcer == nil {
				return &ForwardResponse{Err: fmt.Errorf("SAGE deny: matched domain %q has no enforcer", match.DomainID)}
			}
			decision, decideErr := a.enforcer.Decide(sageCtx, match)
			if decideErr != nil {
				return &ForwardResponse{Err: fmt.Errorf("SAGE Decide: %w", decideErr)}
			}
			if !decision.Allowed {
				return &ForwardResponse{Err: fmt.Errorf("SAGE deny: %s", decision.Reason)}
			}
			if decision.Token == nil {
				return &ForwardResponse{Err: fmt.Errorf("SAGE deny: allow decision has no transaction token")}
			}
			sageToken = decision.Token
			sageCommitMode = match.CommitMode
		default:
			return &ForwardResponse{Err: fmt.Errorf("SAGE deny: unknown resolver outcome %q", match.Outcome)}
		}
	}
	// SAGE's union-flow state is monotone. The default DTFC protocol commits
	// the conservative post-state before any backend effect. A crash can then
	// leave extra taint (availability/BBR cost), but never an unrecorded effect.
	if sageToken != nil && sageCommitMode == sagedomain.CommitModeTaintFirst {
		if commitErr := a.enforcer.Commit(sageCtx, *sageToken); commitErr != nil {
			// P0 fix: Commit failed while SAGE still holds a pending decision.
			// Abort it so the domain is not permanently blocked.
			abortCtx, abortCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer abortCancel()
			_ = a.enforcer.Abort(abortCtx, *sageToken)
			return &ForwardResponse{Err: fmt.Errorf("SAGE durable pre-commit failed before backend effect: %w", commitErr)}
		}
	}

	scrubRes := <-scrubCh
	finalHeaders := a.injector.Inject(scrubRes.headers, destApp.ID)
	fullReq := encodeHTTP(parsed.Method, parsed.RawURI, parsed.Host, finalHeaders, parsed.Body)
	// ========================================================
	// Phase 3: 转发到目标应用后端
	// ========================================================
	resp, err := a.forward(destApp.ID, fullReq)
	if err != nil {
		if sageToken != nil {
			abortCtx, abortCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer abortCancel()
			_ = a.enforcer.Abort(abortCtx, *sageToken)
		}
		return &ForwardResponse{Err: err}
	}
	if sageToken != nil && sageCommitMode == sagedomain.CommitModeEffectFirstLegacy {
		if commitErr := a.enforcer.Commit(sageCtx, *sageToken); commitErr != nil {
			return &ForwardResponse{Err: fmt.Errorf("backend effect completed but SAGE Commit failed: %w", commitErr)}
		}
	}
	// ========================================================
	// Phase 4: 响应过滤
	// ========================================================
	respHeaders, respBody := splitHTTPResponse(resp)
	scrubbedRespHeaders := a.scrubber.ScrubResponse(respHeaders, destApp.ID)
	fullResp := encodeHTTPResponse(resp, scrubbedRespHeaders, respBody)
	return &ForwardResponse{Payload: fullResp}
}

// validateCrossAppToken 从 Header 中提取跨应用 Token 并校验
func (a *HTTPAdapter) validateCrossAppToken(headers map[string]string, from, to, reqPath, method string) bool {
	if a.tokenMgr == nil {
		return false
	}
	token := headers["X-Cross-App-Token"]
	if token == "" {
		return false
	}
	ok, _ := a.tokenMgr.Validate(token, from, to, reqPath, method)
	return ok
}

func (a *HTTPAdapter) forward(appID string, data []byte) ([]byte, error) {
	conn, backend, err := a.pools.Get(appID)
	if err != nil {
		return nil, fmt.Errorf("pool get %s: %w", appID, err)
	}

	if _, err := conn.Write(data); err != nil {
		conn.Close()
		return nil, fmt.Errorf("write to %s: %w", backend, err)
	}

	// HTTP/1.1 responses are self-delimiting (Content-Length or chunked).  Do
	// not half-close the write side or read until EOF: either action prevents
	// the upstream pool from reusing a healthy persistent connection.
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read from %s: %w", backend, err)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 10<<20+1))
	_ = response.Body.Close()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read body from %s: %w", backend, err)
	}
	if len(body) > 10<<20 {
		conn.Close()
		return nil, fmt.Errorf("response too large: %d bytes", len(body))
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	var encoded bytes.Buffer
	if err := response.Write(&encoded); err != nil {
		conn.Close()
		return nil, fmt.Errorf("encode response from %s: %w", backend, err)
	}
	if response.Close {
		conn.Close()
	} else {
		a.pools.Put(appID, backend, conn)
	}
	return encoded.Bytes(), nil
}

// ============================================================
// HTTP 解析/编码
// ============================================================

func parseHTTP(raw []byte) (*ParsedHTTP, error) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, err
	}
	defer req.Body.Close()

	body, err := io.ReadAll(io.LimitReader(req.Body, maxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if len(body) > maxBodySize {
		return nil, fmt.Errorf("request body too large: %d bytes (limit %d)", len(body), maxBodySize)
	}

	headers := make(map[string]string, len(req.Header))
	for k, v := range req.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	cleanPath := path.Clean(req.URL.Path)
	if cleanPath == "." {
		cleanPath = "/"
	}

	cleanURI := cleanPath
	if req.URL.RawQuery != "" {
		cleanURI = cleanPath + "?" + req.URL.RawQuery
	}

	return &ParsedHTTP{
		Method:  req.Method,
		Path:    cleanPath,
		RawURI:  cleanURI,
		Host:    req.Host,
		Headers: headers,
		Body:    body,
		Raw:     raw,
	}, nil
}

func encodeHTTP(method, path, host string, headers map[string]string, body []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(body) + 256)
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&buf, "Host: %s\r\n", host)
	for k, v := range headers {
		fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	buf.WriteString("\r\n")
	buf.Write(body)
	return buf.Bytes()
}

func splitHTTPResponse(resp []byte) (map[string]string, []byte) {
	headers := make(map[string]string)
	idx := bytes.Index(resp, []byte("\r\n\r\n"))
	if idx < 0 {
		return headers, resp
	}
	headerPart := resp[:idx]
	body := resp[idx+4:]

	lines := bytes.Split(headerPart, []byte("\r\n"))
	for _, line := range lines[1:] {
		colonIdx := bytes.IndexByte(line, ':')
		if colonIdx < 0 {
			continue
		}
		key := string(bytes.TrimSpace(line[:colonIdx]))
		val := string(bytes.TrimSpace(line[colonIdx+1:]))
		headers[key] = val
	}
	return headers, body
}

func encodeHTTPResponse(originalResp []byte, scrubbedHeaders map[string]string, body []byte) []byte {
	idx := bytes.Index(originalResp, []byte("\r\n\r\n"))
	if idx < 0 {
		return originalResp
	}

	headerPart := originalResp[:idx]
	firstLineEnd := bytes.Index(headerPart, []byte("\r\n"))
	if firstLineEnd < 0 {
		return originalResp
	}
	statusLine := headerPart[:firstLineEnd]

	var buf bytes.Buffer
	buf.Write(statusLine)
	buf.WriteString("\r\n")
	for k, v := range scrubbedHeaders {
		fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	buf.WriteString("\r\n")
	buf.Write(body)
	return buf.Bytes()
}
