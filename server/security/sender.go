package security

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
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
	if s == nil || s.pools == nil {
		return nil, fmt.Errorf("sender pool manager is unavailable")
	}
	conn, backend, err := s.pools.Get(appID)
	if err != nil {
		return nil, fmt.Errorf("pool get %s: %w", appID, err)
	}
	if _, err := conn.Write(data); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write to %s: %w", backend, err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read from %s: %w", backend, err)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSenderResponseSize+1))
	_ = response.Body.Close()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read body from %s: %w", backend, err)
	}
	if len(body) > maxSenderResponseSize {
		_ = conn.Close()
		return nil, fmt.Errorf("response too large: %d bytes", len(body))
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	var encoded bytes.Buffer
	if err := response.Write(&encoded); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("encode response from %s: %w", backend, err)
	}
	if response.Close {
		_ = conn.Close()
	} else {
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
