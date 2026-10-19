package security

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"Threshold/server/security/upstream"
)

const maxSenderResponseSize = 10 << 20

// Sender is the single effect boundary behind every Runtime Adapter. Adapters
// decide policy and prepare protocol bytes; they never dial or operate the
// PoolManager directly.
type Sender struct {
	pools *upstream.PoolManager
}

func NewSender(pools *upstream.PoolManager) *Sender {
	return &Sender{pools: pools}
}

// RoundTripHTTP preserves HTTP/1.1 message boundaries and returns reusable
// persistent connections to the App-scoped pool.
func (s *Sender) RoundTripHTTP(appID string, data []byte) ([]byte, error) {
	return s.roundTripHTTP(appID, data, 0, maxSenderResponseSize, false)
}

// RoundTripProtocolHTTP 与普通 Adapter 使用同一个 Sender 和 App 隔离池，但在读
// 消息体之前拒绝 SSE/非 JSON，并用整次 I/O 截止时间与字节预算限制慢/无限响应。
// 不能先 io.ReadAll(SSE) 再检查 Content-Type，否则“拒绝流式”仍可能永久占连接。
func (s *Sender) RoundTripProtocolHTTP(appID string, data []byte, timeout time.Duration, maxBytes int) ([]byte, error) {
	if timeout <= 0 || timeout > 120*time.Second || maxBytes < 1 || maxBytes > 1<<20 {
		return nil, fmt.Errorf("invalid protocol response budget")
	}
	return s.roundTripHTTP(appID, data, timeout, maxBytes, true)
}

func (s *Sender) roundTripHTTP(appID string, data []byte, timeout time.Duration, maxBytes int, jsonOnly bool) ([]byte, error) {
	if s == nil || s.pools == nil {
		return nil, fmt.Errorf("sender pool manager is unavailable")
	}
	conn, backend, err := s.pools.Get(appID)
	if err != nil {
		return nil, fmt.Errorf("pool get %s: %w", appID, err)
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if n, err := conn.Write(data); err != nil || n != len(data) {
		_ = conn.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
		return nil, fmt.Errorf("write to %s: %w", backend, err)
	}
	var reader io.Reader = conn
	if jsonOnly {
		reader = io.LimitReader(conn, int64(maxBytes)+(64<<10))
	}
	response, err := http.ReadResponse(bufio.NewReader(reader), nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read from %s: %w", backend, err)
	}
	if jsonOnly {
		media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || response.StatusCode != http.StatusOK {
			conn.Close()
			response.Body.Close()
			return nil, fmt.Errorf("semantic parser: protocol subset requires HTTP 200 JSON response")
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxBytes)+1))
	if err != nil {
		_ = conn.Close()
		_ = response.Body.Close()
		return nil, fmt.Errorf("read body from %s: %w", backend, err)
	}
	if len(body) > maxBytes {
		_ = conn.Close()
		_ = response.Body.Close()
		return nil, fmt.Errorf("response too large: %d bytes", len(body))
	}
	_ = response.Body.Close()
	response.Body = io.NopCloser(bytes.NewReader(body))
	var encoded bytes.Buffer
	if err := response.Write(&encoded); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("encode response from %s: %w", backend, err)
	}
	if response.Close {
		_ = conn.Close()
	} else {
		_ = conn.SetDeadline(time.Time{})
		s.pools.Put(appID, backend, conn)
	}
	return encoded.Bytes(), nil
}

// RoundTripOpaque is conservative when no parser can identify a reusable
// application response boundary.
func (s *Sender) RoundTripOpaque(appID string, data []byte, readTimeout time.Duration) ([]byte, error) {
	if s == nil || s.pools == nil {
		return nil, fmt.Errorf("sender pool manager is unavailable")
	}
	conn, _, err := s.pools.Get(appID)
	if err != nil {
		return nil, fmt.Errorf("pool get: %w", err)
	}
	defer conn.Close()
	if _, err := conn.Write(data); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	if readTimeout <= 0 {
		readTimeout = 10 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	response, err := io.ReadAll(io.LimitReader(conn, maxSenderResponseSize+1))
	if err != nil && len(response) == 0 {
		return nil, fmt.Errorf("read: %w", err)
	}
	if len(response) > maxSenderResponseSize {
		return nil, fmt.Errorf("response too large: %d bytes", len(response))
	}
	return response, nil
}

// OpenStream obtains a dedicated, non-pooled connection for Stream V1. It
// still uses the same App-scoped dialing policy as request/response Adapters.
func (s *Sender) OpenStream(appID, target string, timeout time.Duration) (net.Conn, error) {
	if s == nil || s.pools == nil {
		return nil, fmt.Errorf("sender pool manager is unavailable")
	}
	return s.pools.DialDedicated(appID, target, timeout)
}
