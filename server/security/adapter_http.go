package security

import (
	"Threshold/server/security/authz"
	"Threshold/server/security/filter"
	"Threshold/server/security/identity"
	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
	"Threshold/server/security/upstream"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const maxBodySize = 1 << 20 // 1MB: HTTP body 大小上限

type HTTPAdapter struct {
	router    *upstream.Router
	injector  *identity.Injector
	whitelist *authz.Whitelist
	scrubber  *filter.Scrubber
	tokenMgr  *authz.TokenManager
	executor  *EffectExecutor
	sender    *Sender
}

// WithRuntimePlugins installs the fully activated external Runtime plugin
// manager. Configuration and remote readiness are verified before this adapter
// becomes visible to requests.
func (a *HTTPAdapter) WithRuntimePlugins(manager *runtimeplugin.Manager) *HTTPAdapter {
	a.executor = &EffectExecutor{}
	if manager != nil {
		a.executor.plugins = manager
	}
	return a
}

// withExecutor 由 Runtime 装配公共执行器；HTTP 只保留协议特有的解析和过滤。
func (a *HTTPAdapter) withExecutor(executor *EffectExecutor) *HTTPAdapter {
	a.executor = executor
	return a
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
		injector:  injector,
		whitelist: whitelist,
		scrubber:  scrubber,
		tokenMgr:  tokenMgr,
		sender:    NewSender(pools),
	}
}

func (a *HTTPAdapter) withSender(sender *Sender) *HTTPAdapter {
	a.sender = sender
	return a
}

func (a *HTTPAdapter) Name() string { return "http" }

func (a *HTTPAdapter) Detect(payload []byte) bool {
	return DetectProtocol(payload) == ProtocolHTTP
}

func (a *HTTPAdapter) Handle(req *ForwardRequest) *ForwardResponse {
	return a.handle(req, false)
}

// handle 共用 HTTP 的固定安全链；AgentAdapter 只增加业务边界，不复制授权和发送。
func (a *HTTPAdapter) handle(req *ForwardRequest, agent bool) *ForwardResponse {
	if req == nil {
		return &ForwardResponse{Err: fmt.Errorf("forward request is nil")}
	}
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
	var semantics *semantic.Manager
	if a.executor != nil {
		semantics = a.executor.semantics
	}
	protected := semantics.Matches(semantic.Input{AppID: destApp.ID, Path: parsed.Path, Direction: semantic.Request}) ||
		semantics.Matches(semantic.Input{AppID: destApp.ID, Path: parsed.Path, Direction: semantic.Response})
	if (protected || semantics.RequiresIdentity(destApp.ID)) && !agent {
		return &ForwardResponse{Err: fmt.Errorf("semantic parser: protected endpoint requires AgentAdapter")}
	}
	if agent {
		if !protected {
			return &ForwardResponse{Err: fmt.Errorf("semantic parser: Agent endpoint is not configured")}
		}
		if err := validateAgentHTTP(parsed); err != nil {
			return &ForwardResponse{Err: err}
		}
		if kind := semantics.ProtocolKind(destApp.ID, parsed.Path); kind != "" {
			if parsed.Method != "POST" {
				return &ForwardResponse{Err: fmt.Errorf("semantic parser: protocol subset requires POST")}
			}
			if media, _, err := mime.ParseMediaType(parsed.Headers["Content-Type"]); err != nil || media != "application/json" {
				return &ForwardResponse{Err: fmt.Errorf("semantic parser: protocol subset requires application/json")}
			}
			if kind == semantic.MCPToolsJSON && parsed.Headers["Mcp-Protocol-Version"] != "2025-11-25" {
				return &ForwardResponse{Err: fmt.Errorf("semantic parser: unsupported MCP protocol version")}
			}
		}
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
	// HTTP Adapter 在此交出完整操作，不再独占插件的事务时序。
	// 固定授权/字段过滤完成后，公共执行器先裁决，再且仅调用一次 Sender。
	operation := &runtimeplugin.Request{
		RequestID: fmt.Sprintf("%s:%d", req.ConnID, time.Now().UnixNano()),
		ConnID:    req.ConnID, DeviceUUID: req.DeviceUUID, AppID: destApp.ID,
		Target: req.Target, Protocol: "http", Method: parsed.Method, Path: parsed.Path, Body: parsed.Body,
	}
	if a.executor != nil && a.executor.semantics.Matches(semantic.Input{AppID: destApp.ID, Path: parsed.Path, Direction: semantic.Request}) {
		encoding := parsed.Headers["Content-Encoding"]
		if encoding != "" && !strings.EqualFold(encoding, "identity") {
			return &ForwardResponse{Err: fmt.Errorf("semantic parser request denied: unsupported content encoding %q", encoding)}
		}
	}
	decoder := decodeSemanticHTTPResponse
	if semantics.ProtocolKind(destApp.ID, parsed.Path) != "" {
		decoder = decodeProtocolHTTPResponse
	}
	result, err := a.executor.ExecuteMessages(context.Background(), operation, decoder, encodeSemanticHTTPResponse, func(body []byte) ([]byte, error) {
		if !bytes.Equal(body, parsed.Body) {
			// 语义清洗改变了正文，不能携带原文的摘要或签名冒充仍有效。
			for key := range finalHeaders {
				switch strings.ToLower(key) {
				case "content-md5", "digest", "content-digest", "repr-digest", "signature", "signature-input":
					delete(finalHeaders, key)
				}
			}
		}
		fullReq := encodeHTTP(parsed.Method, parsed.RawURI, parsed.Host, finalHeaders, body)
		if semantics.ProtocolKind(destApp.ID, parsed.Path) != "" {
			timeout, budget := semantics.ProtocolResponseBudget(destApp.ID, parsed.Path)
			return a.sender.RoundTripProtocolHTTP(destApp.ID, fullReq, time.Duration(timeout)*time.Millisecond, budget)
		}
		return a.forward(destApp.ID, fullReq)
	})
	if err != nil {
		return &ForwardResponse{Err: err}
	}
	resp := result.Payload
	// ========================================================
	// Phase 4: 响应过滤
	// ========================================================
	respHeaders, respBody := splitHTTPResponse(resp)
	scrubbedRespHeaders := a.scrubber.ScrubResponse(respHeaders, destApp.ID)
	fullResp := encodeHTTPResponse(resp, scrubbedRespHeaders, respBody)
	return &ForwardResponse{Payload: fullResp, SemanticEvents: result.Events}
}

// encodeSemanticHTTPResponse 只替换已还原的消息体，重新生成长度和分块信息。
// 清洗后旧摘要/签名不再有效，故移除传输摘要与缓存验证器；不伪造重新签名。
func encodeSemanticHTTPResponse(raw, body []byte) ([]byte, error) {
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		return nil, err
	}
	_ = response.Body.Close()
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	response.TransferEncoding = nil
	response.Trailer = nil
	for _, key := range []string{"Content-Length", "Transfer-Encoding", "Trailer", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "ETag", "Signature", "Signature-Input"} {
		response.Header.Del(key)
	}
	var out bytes.Buffer
	if err := response.Write(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// 完整 JSON 子集不接纳 SSE/空 202/HTML；否则通用 JSON 解码器可能漏看承载语义。
func decodeProtocolHTTPResponse(raw []byte) ([]byte, error) {
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("protocol subset requires HTTP 200 JSON response")
	}
	return decodeSemanticHTTPResponse(raw)
}

// decodeSemanticHTTPResponse 只为显式开启响应解析的作用域调用，
// 通过标准库还原消息体，不把 HTTP 头、chunked 编码或任意网络分片当 Agent 文本。
// 应用层 gzip 等内容编码未在此解压，必须显式拒绝，避免检查的是压缩数据而非真实内容。
func decodeSemanticHTTPResponse(raw []byte) ([]byte, error) {
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	encoding := response.Header.Get("Content-Encoding")
	if encoding != "" && encoding != "identity" {
		return nil, fmt.Errorf("unsupported content encoding %q", encoding)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodySize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodySize {
		return nil, fmt.Errorf("semantic response exceeds %d bytes", maxBodySize)
	}
	return body, nil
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
	return a.sender.RoundTripHTTP(appID, data)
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
		if len(v) > 1 && (k == "Content-Type" || k == "Content-Encoding") {
			return nil, fmt.Errorf("ambiguous repeated content header")
		}
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	cleanPath := path.Clean(req.URL.Path)
	if cleanPath == "." {
		cleanPath = "/"
	}

	// 安全检查使用已解码、规范化的 Path，但发往后端必须重新转义。直接拼 Path 会
	// 将路径中的 %3f/%23 或转义换行变成请求行语法，造成检查路径与后端解释不同。
	cleanURI := (&url.URL{Path: cleanPath}).EscapedPath()
	if req.URL.RawQuery != "" {
		cleanURI += "?" + req.URL.RawQuery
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
		// 每次按最终正文重新定界，不能保留原 Content-Length 再追加一个新值。
		// parseHTTP 已还原分块消息体，转发时也不能沿用 Transfer-Encoding。
		switch strings.ToLower(k) {
		case "content-length", "transfer-encoding", "trailer", "host":
			continue
		}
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
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	buf.WriteString("\r\n")
	buf.Write(body)
	return buf.Bytes()
}
