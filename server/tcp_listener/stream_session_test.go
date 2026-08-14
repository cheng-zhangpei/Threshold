package tcplistener

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const streamTestTimeout = 3 * time.Second

func TestStreamSessionPreservesByteStreamAcrossChunks(t *testing.T) {
	app, sessionClient := net.Pipe()
	sessionUpstream, backend := net.Pipe()
	defer app.Close()
	defer backend.Close()

	session := mustNewStreamSession(t, sessionClient, sessionUpstream, StreamSessionConfig{})
	runErr := runStreamSession(session, context.Background())

	wantRequest := []byte("GET /split HTTP/1.1\r\nHost: example\r\n\r\nbody")
	backendErr := make(chan error, 1)
	go func() {
		got := make([]byte, len(wantRequest))
		if _, err := io.ReadFull(backend, got); err != nil {
			backendErr <- err
			return
		}
		if !bytes.Equal(got, wantRequest) {
			backendErr <- fmt.Errorf("request mismatch: got %q want %q", got, wantRequest)
			return
		}
		for _, part := range [][]byte{[]byte("HTTP/1.1 200 OK\r\n"), []byte("Content-Length: 4\r\n\r\npong")} {
			if _, err := backend.Write(part); err != nil {
				backendErr <- err
				return
			}
		}
		backendErr <- backend.Close()
	}()

	for _, part := range [][]byte{wantRequest[:7], wantRequest[7:31], wantRequest[31:]} {
		if err := sendFrame(app, part); err != nil {
			t.Fatalf("send request chunk: %v", err)
		}
	}

	gotResponse, err := collectStreamResponse(app)
	if err != nil {
		t.Fatal(err)
	}
	wantResponse := []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
	if !bytes.Equal(gotResponse, wantResponse) {
		t.Fatalf("response mismatch: got %q want %q", gotResponse, wantResponse)
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	if err := waitStreamResult(backendErr); err != nil {
		t.Fatalf("backend: %v", err)
	}
	if err := waitStreamResult(runErr); err != nil {
		t.Fatalf("session: %v", err)
	}
}

func TestStreamSessionForwardsProactiveUpstreamData(t *testing.T) {
	app, sessionClient := net.Pipe()
	sessionUpstream, backend := net.Pipe()
	defer app.Close()
	defer backend.Close()

	session := mustNewStreamSession(t, sessionClient, sessionUpstream, StreamSessionConfig{})
	runErr := runStreamSession(session, context.Background())
	backendErr := make(chan error, 1)
	go func() {
		if _, err := backend.Write([]byte("redis-banner\r\n")); err != nil {
			backendErr <- err
			return
		}
		backendErr <- backend.Close()
	}()

	got, err := collectStreamResponse(app)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "redis-banner\r\n" {
		t.Fatalf("got %q", got)
	}
	_ = app.Close()
	if err := waitStreamResult(backendErr); err != nil {
		t.Fatalf("backend: %v", err)
	}
	if err := waitStreamResult(runErr); err != nil {
		t.Fatalf("session: %v", err)
	}
}

func TestStreamSessionSupportsSimultaneousBidirectionalTraffic(t *testing.T) {
	app, sessionClient := net.Pipe()
	sessionUpstream, backend := net.Pipe()
	defer app.Close()
	defer backend.Close()

	session := mustNewStreamSession(t, sessionClient, sessionUpstream, StreamSessionConfig{
		ReadBufferSize: 4096,
	})
	runErr := runStreamSession(session, context.Background())

	wantRequest := bytes.Repeat([]byte("request-"), 32*1024)
	wantResponse := bytes.Repeat([]byte("response-"), 32*1024)
	requestErr := make(chan error, 1)
	backendReadErr := make(chan error, 1)
	backendWriteErr := make(chan error, 1)

	go func() { requestErr <- sendFrame(app, wantRequest) }()
	go func() {
		got := make([]byte, len(wantRequest))
		_, err := io.ReadFull(backend, got)
		if err == nil && !bytes.Equal(got, wantRequest) {
			err = errors.New("concurrent request bytes changed")
		}
		backendReadErr <- err
	}()
	go func() {
		_, err := backend.Write(wantResponse)
		if err == nil {
			err = backend.Close()
		}
		backendWriteErr <- err
	}()

	gotResponse, err := collectStreamResponse(app)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotResponse, wantResponse) {
		t.Fatal("concurrent response bytes changed")
	}
	_ = app.Close()
	for name, result := range map[string]<-chan error{
		"request writer": requestErr,
		"backend reader": backendReadErr,
		"backend writer": backendWriteErr,
		"stream session": runErr,
	} {
		if err := waitStreamResult(result); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestStreamSessionHalfCloseAllowsFinalUpstreamResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	backendConn := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		backendConn <- conn
	}()

	upstream, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var backend net.Conn
	select {
	case backend = <-backendConn:
	case err := <-acceptErr:
		t.Fatal(err)
	case <-time.After(streamTestTimeout):
		t.Fatal("accept timed out")
	}
	defer backend.Close()

	app, sessionClient := net.Pipe()
	defer app.Close()
	session := mustNewStreamSession(t, sessionClient, upstream, StreamSessionConfig{})
	runErr := runStreamSession(session, context.Background())
	backendErr := make(chan error, 1)
	go func() {
		request, err := io.ReadAll(backend)
		if err == nil && string(request) != "command" {
			err = fmt.Errorf("got request %q", request)
		}
		if err == nil {
			_, err = backend.Write([]byte("after-fin"))
		}
		if closeErr := backend.Close(); err == nil {
			err = closeErr
		}
		backendErr <- err
	}()

	if err := sendFrame(app, []byte("command")); err != nil {
		t.Fatal(err)
	}
	// A zero-length frame is the Stream V1 client FIN marker. Write only its
	// length header: net.Pipe intentionally does not guarantee a zero-byte
	// Write behaves like a wire no-op.
	if _, err := app.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	got, err := collectStreamResponse(app)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "after-fin" {
		t.Fatalf("got %q", got)
	}
	if err := waitStreamResult(backendErr); err != nil {
		t.Fatalf("backend: %v", err)
	}
	if err := waitStreamResult(runErr); err != nil {
		t.Fatalf("session: %v", err)
	}
}

func TestStreamSessionRejectsOversizedChunk(t *testing.T) {
	app, sessionClient := net.Pipe()
	sessionUpstream, backend := net.Pipe()
	defer app.Close()
	defer backend.Close()

	session := mustNewStreamSession(t, sessionClient, sessionUpstream, StreamSessionConfig{
		MaxChunkSize: 8,
		ErrorDetail:  true,
	})
	runErr := runStreamSession(session, context.Background())

	var header [4]byte
	binary.BigEndian.PutUint32(header[:], 9)
	if _, err := app.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	status, detail, err := readRespStatus(app)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusError {
		t.Fatalf("status = %d, want %d", status, StatusError)
	}
	if !strings.Contains(string(detail), "payload too large") {
		t.Fatalf("unexpected error detail %q", detail)
	}
	if len(detail) > 256 {
		t.Fatalf("error detail has %d bytes", len(detail))
	}

	err = waitStreamResult(runErr)
	var streamErr *StreamSessionError
	if !errors.As(err, &streamErr) {
		t.Fatalf("got %v, want StreamSessionError", err)
	}
	if streamErr.Direction != directionClientToUpstream || streamErr.Operation != "read frame" {
		t.Fatalf("unexpected stream error: %+v", streamErr)
	}
}

func TestStreamSessionCancellationClosesIdleConnections(t *testing.T) {
	app, sessionClient := net.Pipe()
	sessionUpstream, backend := net.Pipe()
	defer app.Close()
	defer backend.Close()

	session := mustNewStreamSession(t, sessionClient, sessionUpstream, StreamSessionConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	runErr := runStreamSession(session, ctx)
	cancel()
	if err := waitStreamResult(runErr); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestNewStreamSessionRejectsNilConnections(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if _, err := NewStreamSession(nil, left, StreamSessionConfig{}); err == nil {
		t.Fatal("expected nil client error")
	}
	if _, err := NewStreamSession(left, nil, StreamSessionConfig{}); err == nil {
		t.Fatal("expected nil upstream error")
	}
}

func mustNewStreamSession(t *testing.T, client, upstream net.Conn, cfg StreamSessionConfig) *StreamSession {
	t.Helper()
	session, err := NewStreamSession(client, upstream, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func runStreamSession(session *StreamSession, ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() { result <- session.Run(ctx) }()
	return result
}

func collectStreamResponse(conn net.Conn) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(streamTestTimeout)); err != nil {
		return nil, err
	}
	defer conn.SetReadDeadline(time.Time{})
	var response []byte
	for {
		status, payload, err := readRespStatus(conn)
		if err != nil {
			return nil, err
		}
		switch status {
		case StatusOK:
			response = append(response, payload...)
		case StatusEOF:
			return response, nil
		case StatusError:
			return nil, fmt.Errorf("stream error: %s", payload)
		default:
			return nil, fmt.Errorf("unexpected stream status %d", status)
		}
	}
}

func waitStreamResult(result <-chan error) error {
	select {
	case err := <-result:
		return err
	case <-time.After(streamTestTimeout):
		return errors.New("timed out")
	}
}
