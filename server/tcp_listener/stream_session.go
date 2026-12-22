package tcplistener

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	defaultStreamReadBufferSize = 32 << 10
	defaultStreamStallTimeout   = 10 * time.Second
)

type StreamSessionConfig struct {
	MaxChunkSize   int
	ReadBufferSize int
	ErrorDetail    bool
	StallTimeout   time.Duration
}

func (c *StreamSessionConfig) applyDefaults() {
	if c.MaxChunkSize <= 0 {
		c.MaxChunkSize = MaxPayloadSize
	}
	if c.ReadBufferSize <= 0 {
		c.ReadBufferSize = defaultStreamReadBufferSize
	}
	if c.ReadBufferSize > c.MaxChunkSize {
		c.ReadBufferSize = c.MaxChunkSize
	}
	if c.StallTimeout <= 0 {
		c.StallTimeout = defaultStreamStallTimeout
	}
}

type StreamSession struct {
	activity *activity
	client   net.Conn
	upstream net.Conn
	cfg      StreamSessionConfig

	writeMu      sync.Mutex
	terminalOnce sync.Once
	closeOnce    sync.Once
}

const (
	directionClientToUpstream = "client_to_upstream"
	directionUpstreamToClient = "upstream_to_client"
)

type streamResult struct {
	direction string
	terminal  bool
	err       error
}

type StreamSessionError struct {
	Direction string
	Operation string
	Err       error
}

func (e *StreamSessionError) Error() string {
	return fmt.Sprintf("stream %s %s: %v", e.Direction, e.Operation, e.Err)
}

func (e *StreamSessionError) Unwrap() error { return e.Err }

func NewStreamSession(client, upstream net.Conn, cfg StreamSessionConfig) (*StreamSession, error) {
	if client == nil {
		return nil, fmt.Errorf("stream client connection is nil")
	}
	if upstream == nil {
		return nil, fmt.Errorf("stream upstream connection is nil")
	}
	cfg.applyDefaults()
	return &StreamSession{client: client, upstream: upstream, cfg: cfg}, nil
}

// Run forwards Stream V1 chunks until both directions half-close, one side
// disconnects, a terminal error occurs, or ctx is canceled. Run owns both
// connections and closes them before returning.
func (s *StreamSession) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	results := make(chan streamResult, 2)
	go func() { results <- s.clientToUpstream() }()
	go func() { results <- s.upstreamToClient() }()

	completed := 0
	var firstErr error
	for completed < 2 {
		select {
		case result := <-results:
			completed++
			if result.err != nil && firstErr == nil {
				firstErr = result.err
			}
			if result.terminal {
				s.close()
				for completed < 2 {
					other := <-results
					completed++
					if other.err != nil && firstErr == nil {
						firstErr = other.err
					}
				}
				return firstErr
			}
		case <-ctx.Done():
			s.close()
			for completed < 2 {
				<-results
				completed++
			}
			return ctx.Err()
		}
	}
	s.close()
	return firstErr
}

func (s *StreamSession) clientToUpstream() streamResult {
	for {
		chunk, err := readFrame(s.client, s.cfg.MaxChunkSize)
		if err != nil {
			if isNormalStreamClose(err) {
				return streamResult{direction: directionClientToUpstream, terminal: true}
			}
			wrapped := &StreamSessionError{
				Direction: directionClientToUpstream,
				Operation: "read frame",
				Err:       err,
			}
			s.writeTerminal(StatusError, wrapped)
			return streamResult{direction: directionClientToUpstream, terminal: true, err: wrapped}
		}

		if len(chunk) == 0 {
			if err := closeWrite(s.upstream); err != nil {
				wrapped := &StreamSessionError{
					Direction: directionClientToUpstream,
					Operation: "half-close upstream",
					Err:       err,
				}
				s.writeTerminal(StatusError, wrapped)
				return streamResult{direction: directionClientToUpstream, terminal: true, err: wrapped}
			}
			return streamResult{direction: directionClientToUpstream}
		}

		if err := s.writeUpstream(chunk); err != nil {
			wrapped := &StreamSessionError{
				Direction: directionClientToUpstream,
				Operation: "write upstream",
				Err:       err,
			}
			s.writeTerminal(StatusError, wrapped)
			return streamResult{direction: directionClientToUpstream, terminal: true, err: wrapped}
		}
		s.activity.forwarded(len(chunk))
	}
}

func (s *StreamSession) upstreamToClient() streamResult {
	buf := make([]byte, s.cfg.ReadBufferSize)
	for {
		n, err := s.upstream.Read(buf)
		if n > 0 {
			if writeErr := s.writeServerFrame(StatusOK, buf[:n]); writeErr != nil {
				wrapped := &StreamSessionError{
					Direction: directionUpstreamToClient,
					Operation: "write client data",
					Err:       writeErr,
				}
				return streamResult{direction: directionUpstreamToClient, terminal: true, err: wrapped}
			}
			s.activity.forwarded(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if writeErr := s.writeServerFrame(StatusEOF, nil); writeErr != nil {
					wrapped := &StreamSessionError{
						Direction: directionUpstreamToClient,
						Operation: "write client EOF",
						Err:       writeErr,
					}
					return streamResult{direction: directionUpstreamToClient, terminal: true, err: wrapped}
				}
				return streamResult{direction: directionUpstreamToClient}
			}
			if isNormalStreamClose(err) {
				return streamResult{direction: directionUpstreamToClient, terminal: true}
			}
			wrapped := &StreamSessionError{
				Direction: directionUpstreamToClient,
				Operation: "read upstream",
				Err:       err,
			}
			s.writeTerminal(StatusError, wrapped)
			return streamResult{direction: directionUpstreamToClient, terminal: true, err: wrapped}
		}
		if n == 0 {
			wrapped := &StreamSessionError{
				Direction: directionUpstreamToClient,
				Operation: "read upstream",
				Err:       io.ErrNoProgress,
			}
			s.writeTerminal(StatusError, wrapped)
			return streamResult{direction: directionUpstreamToClient, terminal: true, err: wrapped}
		}
	}
}

func (s *StreamSession) writeUpstream(payload []byte) error {
	if err := s.upstream.SetWriteDeadline(time.Now().Add(s.cfg.StallTimeout)); err != nil {
		return err
	}
	defer s.upstream.SetWriteDeadline(time.Time{})
	return writeFull(s.upstream, payload)
}

func (s *StreamSession) writeServerFrame(status byte, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.client.SetWriteDeadline(time.Now().Add(s.cfg.StallTimeout)); err != nil {
		return err
	}
	defer s.client.SetWriteDeadline(time.Time{})
	return writeRespFrame(s.client, status, payload)
}

func (s *StreamSession) writeTerminal(status byte, cause error) {
	s.terminalOnce.Do(func() {
		var payload []byte
		if s.cfg.ErrorDetail && cause != nil {
			const maxErrorDetail = 256
			message := cause.Error()
			if len(message) > maxErrorDetail {
				message = message[:maxErrorDetail]
			}
			payload = []byte(message)
		}
		_ = s.writeServerFrame(status, payload)
	})
}

func (s *StreamSession) close() {
	s.closeOnce.Do(func() {
		_ = s.client.Close()
		_ = s.upstream.Close()
	})
}

func closeWrite(conn net.Conn) error {
	type closeWriter interface {
		CloseWrite() error
	}
	cw, ok := conn.(closeWriter)
	if !ok {
		return fmt.Errorf("connection %T does not support CloseWrite", conn)
	}
	return cw.CloseWrite()
}

func isNormalStreamClose(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}
