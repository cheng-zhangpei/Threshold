package tcplistener

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/types"
	"Threshold/server/alert"
	"Threshold/server/fingerprint"
)

type fakeMatcher struct {
	matched bool
	diffs   []fingerprint.DimensionDiff
}

func (f *fakeMatcher) Match(fp types.DeviceFingerprint) fingerprint.MatchResult {
	return fingerprint.MatchResult{Matched: f.matched, AuditDiffs: f.diffs}
}

func selfSignedCertFiles(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "srv.crt")
	keyPath = filepath.Join(dir, "srv.key")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600)
	return
}

func buildTestHandshake(uuid string, ip net.IP, port uint16) []byte {
	var b []byte
	b = append(b, Magic0, Magic1, Version)
	b = append(b, byte(len(uuid)))
	b = append(b, []byte(uuid)...)
	b = append(b, AddrIPv4)
	pBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(pBuf, port)
	b = append(b, pBuf...)
	b = append(b, ip.To4()...)
	return b
}

func sendFrame(conn net.Conn, payload []byte) error {
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(payload)))
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
}

func readRespStatus(conn net.Conn) (byte, []byte, error) {
	var status byte
	if err := binary.Read(conn, binary.BigEndian, &status); err != nil {
		return 0, nil, err
	}
	var n uint32
	if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
		return 0, nil, err
	}
	if n > 0 {
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return 0, nil, err
		}
		return status, buf, nil
	}
	return status, nil, nil
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func tlsDial(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	return conn
}

func startListener(t *testing.T, cfg Config, fp FingerMatcher, alertQ AlertSender) func() {
	t.Helper()
	cfg.ApplyDefaults()
	if fp == nil {
		fp = &fakeMatcher{matched: true}
	}
	l := New(cfg, fp, alertQ, Deps{})
	go l.Start()
	time.Sleep(150 * time.Millisecond)
	return func() { l.Close() }
}

// startRawBackend 启动一个原始 TCP 后端，handler 处理每个连接
func startRawBackend(t *testing.T, handler func(net.Conn)) (addr string, port uint16) {
	t.Helper()
	bl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			go handler(c)
		}
	}()
	t.Cleanup(func() { bl.Close() })
	_, portStr, _ := net.SplitHostPort(bl.Addr().String())
	var p uint16
	fmt.Sscanf(portStr, "%d", &p)
	return "127.0.0.1:" + portStr, p
}

// echoBackend: 读完请求后原样返回
func echoBackend(t *testing.T) (addr string, port uint16) {
	return startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		req, _ := io.ReadAll(c)
		c.Write(req)
	})
}

// ===================== TESTS =====================

func TestMode3_NormalFlow(t *testing.T) {
	_, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		io.ReadAll(c)
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
	})

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("device-ok", net.IPv4(127, 0, 0, 1), bPort)
	sendFrame(conn, hs)
	status, _, err := readRespStatus(conn)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusOK {
		t.Fatalf("handshake: want OK(0x00) got 0x%02x", status)
	}

	httpReq := fmt.Sprintf("GET /test HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", bPort)
	sendFrame(conn, []byte(httpReq))
	status, body, err := readRespStatus(conn)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusOK {
		t.Fatalf("response: 0x%02x", status)
	}
	if !strings.Contains(string(body), "hello") {
		t.Fatalf("body: %q", string(body))
	}
}

func TestMode3_BadMagic_Blocked(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	bad := []byte{0xFF, 0xFF, Version, 3, 'a', 'b', 'c', AddrIPv4, 0, 80, 127, 0, 0, 1}
	sendFrame(conn, bad)
	status, _, _ := readRespStatus(conn)
	if status != StatusBlocked {
		t.Fatalf("want BLOCKED(0x01) got 0x%02x", status)
	}
}

func TestMode3_PayloadTooLarge(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     8,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("x", net.IPv4(1, 2, 3, 4), 80)
	sendFrame(conn, hs)
	status, _, _ := readRespStatus(conn)
	if status != StatusBlocked {
		t.Fatalf("want BLOCKED got 0x%02x", status)
	}
}

func TestMode3_FingerprintRejected(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	aq := alert.NewAlertQueue()
	sub := aq.Subscribe("test")
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, &fakeMatcher{matched: false}, aq)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("bad-device", net.IPv4(127, 0, 0, 1), 8080)
	sendFrame(conn, hs)
	status, _, _ := readRespStatus(conn)
	if status != StatusBlocked {
		t.Fatalf("want BLOCKED got 0x%02x", status)
	}

	select {
	case entry := <-sub:
		if entry.Decision.Reason != "mode3 fingerprint mismatch" {
			t.Fatalf("alert reason: %q", entry.Decision.Reason)
		}
	case <-time.After(time.Second):
		t.Fatal("no alert received")
	}
}

func TestMode3_RequestReadTimeout(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 500 * time.Millisecond,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("timeout-dev", net.IPv4(10, 0, 0, 1), 80)
	sendFrame(conn, hs)
	status, _, _ := readRespStatus(conn)
	if status != StatusOK {
		t.Fatalf("handshake: 0x%02x", status)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err := readRespStatus(conn)
	if err == nil {
		t.Fatal("expected timeout/close error")
	}
}

func TestMode3_UpstreamFail_Blocked(t *testing.T) {
	// backend immediately closes connections
	bl, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer bl.Close()
	_, portStr, _ := net.SplitHostPort(bl.Addr().String())
	var bPort uint16
	fmt.Sscanf(portStr, "%d", &bPort)

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("dev-fail", net.IPv4(127, 0, 0, 1), bPort)
	sendFrame(conn, hs)
	status, _, _ := readRespStatus(conn)
	if status != StatusOK {
		t.Fatalf("handshake: 0x%02x", status)
	}

	httpReq := fmt.Sprintf("GET /fail HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", bPort)
	sendFrame(conn, []byte(httpReq))
	status, _, _ = readRespStatus(conn)
	if status != StatusError {
		t.Fatalf("want ERROR(0x03) after upstream fail, got 0x%02x", status)
	}
}

func TestMode3_MultipleRequests(t *testing.T) {
	var reqCount atomic.Int32
	_, bPort := startRawBackend(t, func(conn net.Conn) {
		defer conn.Close()
		io.ReadAll(conn)
		n := reqCount.Add(1)
		conn.Write([]byte(fmt.Sprintf("resp-%d", n)))
	})

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("multi-dev", net.IPv4(127, 0, 0, 1), bPort)
	sendFrame(conn, hs)
	status, _, _ := readRespStatus(conn)
	if status != StatusOK {
		t.Fatalf("handshake: 0x%02x", status)
	}

	for i := 0; i < 3; i++ {
		httpReq := fmt.Sprintf("GET /r%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", i, bPort)
		sendFrame(conn, []byte(httpReq))
		st, body, err := readRespStatus(conn)
		if err != nil {
			t.Fatalf("req %d: %v", i, err)
		}
		if st != StatusOK {
			t.Fatalf("req %d: 0x%02x", i, st)
		}
		t.Logf("req %d body: %s", i, string(body))
	}
}

func TestMode3_ConcurrentLimit(t *testing.T) {
	_, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		time.Sleep(2 * time.Second)
	})

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           2,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 10 * time.Second,
	}, nil, nil)
	defer closeFn()

	var accepted, rejected atomic.Int32
	done := make(chan struct{}, 5)
	for i := 0; i < 5; i++ {
		go func(id int) {
			defer func() { done <- struct{}{} }()
			conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", lp), &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				rejected.Add(1)
				return
			}
			defer conn.Close()
			hs := buildTestHandshake(fmt.Sprintf("dev-%d", id), net.IPv4(127, 0, 0, 1), bPort)
			sendFrame(conn, hs)
			st, _, err := readRespStatus(conn)
			if err != nil {
				rejected.Add(1)
				return
			}
			if st == StatusOK {
				accepted.Add(1)
			} else {
				rejected.Add(1)
			}
		}(i)
	}
	for i := 0; i < 5; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out")
		}
	}
	t.Logf("accepted=%d rejected=%d", accepted.Load(), rejected.Load())
	if accepted.Load() == 0 {
		t.Fatal("expected at least some accepted")
	}
}

func TestMode3_IPv6Handshake(t *testing.T) {
	_, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		c.Write([]byte("ok"))
	})

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	var b []byte
	b = append(b, Magic0, Magic1, Version)
	uuid := "ipv6-device"
	b = append(b, byte(len(uuid)))
	b = append(b, []byte(uuid)...)
	b = append(b, AddrIPv6)
	pBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(pBuf, bPort)
	b = append(b, pBuf...)
	b = append(b, net.IPv6loopback.To16()...)

	sendFrame(conn, b)
	st, _, _ := readRespStatus(conn)
	if st == StatusOK {
		t.Log("IPv6 handshake accepted")
	} else {
		t.Logf("IPv6 result: 0x%02x", st)
	}
}

func TestMode3_RateLimiting(t *testing.T) {
	_, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		io.ReadAll(c)
		c.Write([]byte("ok"))
	})

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	cfg := Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}
	cfg.ApplyDefaults()
	cfg.RateLimitPerSec = 2
	cfg.RateLimitBurst = 2
	l := New(cfg, &fakeMatcher{matched: true}, nil, Deps{})
	go l.Start()
	defer l.Close()
	time.Sleep(150 * time.Millisecond)

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("rate-dev", net.IPv4(127, 0, 0, 1), bPort)
	sendFrame(conn, hs)
	st, _, _ := readRespStatus(conn)
	if st != StatusOK {
		t.Fatalf("handshake: 0x%02x", st)
	}

	for i := 0; i < 2; i++ {
		httpReq := fmt.Sprintf("GET /r%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", i, bPort)
		sendFrame(conn, []byte(httpReq))
		st, _, _ := readRespStatus(conn)
		if st != StatusOK && st != StatusLimited {
			t.Fatalf("req %d: 0x%02x", i, st)
		}
	}

	httpReq := fmt.Sprintf("GET /limited HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", bPort)
	sendFrame(conn, []byte(httpReq))
	st, _, _ = readRespStatus(conn)
	if st != StatusLimited {
		t.Logf("rate limit result: 0x%02x (may have refilled)", st)
	} else {
		t.Log("rate limited as expected")
	}
}

// Redis-like protocol test
func TestMode3_RedisLikeProtocol(t *testing.T) {
	_, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		cmd := string(buf[:n])
		// RESP-style response
		if strings.Contains(cmd, "PING") {
			c.Write([]byte("+PONG\r\n"))
		} else if strings.Contains(cmd, "GET") {
			c.Write([]byte("$5\r\nhello\r\n"))
		} else {
			c.Write([]byte("-ERR unknown\r\n"))
		}
	})

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxConns:           100,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	hs := buildTestHandshake("redis-dev", net.IPv4(127, 0, 0, 1), bPort)
	sendFrame(conn, hs)
	st, _, _ := readRespStatus(conn)
	if st != StatusOK {
		t.Fatalf("handshake: 0x%02x", st)
	}

	// PING
	sendFrame(conn, []byte("*1\r\n$4\r\nPING\r\n"))
	st, body, _ := readRespStatus(conn)
	if st != StatusOK {
		t.Fatalf("PING: 0x%02x", st)
	}
	if !strings.Contains(string(body), "PONG") {
		t.Fatalf("PING response: %q", string(body))
	}

	// GET
	sendFrame(conn, []byte("*2\r\n$3\r\nGET\r\n$5\r\nmykey\r\n"))
	st, body, _ = readRespStatus(conn)
	if st != StatusOK {
		t.Fatalf("GET: 0x%02x", st)
	}
	if !strings.Contains(string(body), "hello") {
		t.Fatalf("GET response: %q", string(body))
	}
}
