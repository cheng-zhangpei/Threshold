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
	"sync"
)

// ============================================================
// HTTP Adapter（fan-out + reduce）
// 吞吐优先：允许内存拷贝，并行度最大化
// ============================================================

type HTTPAdapter struct {
	router    *upstream.Router
	pool      *upstream.Pool
	injector  *identity.Injector
	whitelist *authz.Whitelist
	scrubber  *filter.Scrubber
}

func NewHTTPAdapter(
	router *upstream.Router,
	pool *upstream.Pool,
	injector *identity.Injector,
	whitelist *authz.Whitelist,
	scrubber *filter.Scrubber,
) *HTTPAdapter {
	return &HTTPAdapter{
		router:    router,
		pool:      pool,
		injector:  injector,
		whitelist: whitelist,
		scrubber:  scrubber,
	}
}

func (a *HTTPAdapter) Name() string { return "http" }

func (a *HTTPAdapter) Detect(payload []byte) bool {
	return DetectProtocol(payload) == ProtocolHTTP
}

// ============================================================
// Handle：解析 → fan-out → reduce → 注入 → 转发 → 响应过滤
//
// fan-out 阶段（并行）:
//   g1: Router.Resolve(host, path)  → appID + backend
//   g2: Whitelist.Check(from, to, path, method) → allowed
//
// reduce 阶段（串行）:
//   合并路由 + 白名单结果
//   ScrubRequest(headers, appID) → 过滤请求 headers
//   Inject(headers, appID) → 注入 X-App-ID
//
// 转发阶段（串行）:
//   encode → pool.Get → write → read response → ScrubResponse
// ============================================================

func (a *HTTPAdapter) Handle(req *ForwardRequest) *ForwardResponse {
	// 1. 解析 HTTP
	parsed, err := parseHTTP(req.RawPayload)
	if err != nil {
		return &ForwardResponse{Err: fmt.Errorf("parse HTTP: %w", err)}
	}

	// 2. fan-out：路由解析 + 白名单校验（互不依赖，并行执行）
	type routeResult struct {
		app *upstream.AppConfig
		err error
	}
	type authzResult struct {
		allowed bool
		ttl     string
	}

	routeCh := make(chan routeResult, 1)
	authzCh := make(chan authzResult, 1)

	var wg sync.WaitGroup
	wg.Add(2)

	// g1: 路由解析（只看 host + path）
	host := parsed.Host
	path := parsed.Path
	go func() {
		defer wg.Done()
		app, err := a.router.Resolve(host, path)
		routeCh <- routeResult{app: app, err: err}
	}()

	// g2: 白名单校验（只看 from + to + path + method，与路由无关）
	devUUID := req.DeviceUUID
	target := req.Target
	method := parsed.Method
	go func() {
		defer wg.Done()
		allowed, ttl := a.whitelist.Check(devUUID, target, path, method)
		authzCh <- authzResult{allowed: allowed, ttl: ttl}
	}()

	wg.Wait()
	close(routeCh)
	close(authzCh)

	// 3. reduce：合并 fan-out 结果
	route := <-routeCh
	if route.err != nil {
		return &ForwardResponse{Err: fmt.Errorf("route: %w", route.err)}
	}

	authzRes := <-authzCh
	if !authzRes.allowed {
		return &ForwardResponse{Err: fmt.Errorf("cross-app denied: %s → %s", devUUID, target)}
	}
	_ = authzRes.ttl // TODO: token 签发

	appID := route.app.ID

	// 4. 字段过滤 + 注入（串行，依赖 appID）
	filteredHeaders := a.scrubber.ScrubRequest(parsed.Headers, appID)
	finalHeaders := a.injector.Inject(filteredHeaders, appID)

	// 5. 重新编码 HTTP 请求
	fullReq := encodeHTTP(parsed.Method, parsed.Path, parsed.Host, finalHeaders, parsed.Body)

	// 6. 转发
	backend := route.app.Backend
	resp, err := a.forward(backend, fullReq)
	if err != nil {
		return &ForwardResponse{Err: err}
	}

	// 7. 响应过滤
	respHeaders, respBody := splitHTTPResponse(resp)
	_ = a.scrubber.ScrubResponse(respHeaders, appID)

	return &ForwardResponse{Payload: respBody}
}

// forward 发送请求到后端并读取响应
func (a *HTTPAdapter) forward(backend string, data []byte) ([]byte, error) {
	conn, err := a.pool.Get(backend)
	if err != nil {
		return nil, fmt.Errorf("pool get %s: %w", backend, err)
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

	a.pool.Put(backend, conn)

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

	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	headers := make(map[string]string, len(req.Header))
	for k, v := range req.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	return &ParsedHTTP{
		Method:  req.Method,
		Path:    req.URL.Path,
		Host:    req.Host,
		Headers: headers,
		Body:    body,
		Raw:     raw,
	}, nil
}

func encodeHTTP(method, path, host string, headers map[string]string, body []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(body) + 256) // 预分配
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
