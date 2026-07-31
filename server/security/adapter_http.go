package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/upstream"
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"sync"
)

const maxBodySize = 1 << 20 // 1MB: HTTP body 大小上限

type HTTPAdapter struct {
	router    *upstream.Router
	pools     *upstream.PoolManager
	injector  *identity.Injector
	whitelist *authz.Whitelist
	scrubber  *filter.Scrubber
	tokenMgr  *authz.TokenManager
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

	scrubRes := <-scrubCh
	finalHeaders := a.injector.Inject(scrubRes.headers, destApp.ID)
	fullReq := encodeHTTP(parsed.Method, parsed.RawURI, parsed.Host, finalHeaders, parsed.Body)
	// ========================================================
	// Phase 3: 转发到目标应用后端
	// ========================================================
	resp, err := a.forward(destApp.ID, fullReq)
	if err != nil {
		return &ForwardResponse{Err: err}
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
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	resp, err := io.ReadAll(io.LimitReader(conn, 10<<20+1))
	if err != nil && len(resp) == 0 {
		conn.Close()
		return nil, fmt.Errorf("read from %s: %w", backend, err)
	}
	conn.Close()
	if len(resp) > 10<<20 {
		return nil, fmt.Errorf("response too large: %d bytes", len(resp))
	}
	return resp, nil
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
