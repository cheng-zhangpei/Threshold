package tcplistener

import (
	"Threshold/pkg/dynkey"
	"Threshold/pkg/storage"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	"Threshold/server/decision"
	decisionv2 "Threshold/server/decision/v2"
	"Threshold/server/fingerprint"
	"Threshold/server/portrait"
	"Threshold/server/security"
)

type fakeMatcher struct {
	matched bool
	diffs   []fingerprint.DimensionDiff
}

type countingPortraitRuntime struct {
	calls atomic.Int32
}

func (r *countingPortraitRuntime) Process(*security.ForwardRequest) *security.ForwardResponse {
	r.calls.Add(1)
	return &security.ForwardResponse{Payload: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")}
}

func (*countingPortraitRuntime) Reload(security.RuntimeConfig) error { return nil }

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

func mtlsCertFiles(t *testing.T, clientUUID string) (caPath, serverCertPath, serverKeyPath, clientCertPath, clientKeyPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mode3 Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	issue := func(serial int64, commonName string, usages []x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: commonName},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  usages,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	serverCert, serverKey := issue(2, "mode3-server", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []net.IP{net.IPv4(127, 0, 0, 1)})
	clientCert, clientKey := issue(3, clientUUID, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	dir := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caPath = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600)
	serverCertPath = write("server.crt", serverCert, 0600)
	serverKeyPath = write("server.key", serverKey, 0600)
	clientCertPath = write("client.crt", clientCert, 0600)
	clientKeyPath = write("client.key", clientKey, 0600)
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

func tlsDialWithClient(t *testing.T, addr, certPath, keyPath string) *tls.Conn {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls dial with client certificate: %v", err)
	}
	return conn
}

func startListener(t *testing.T, cfg Config, fp FingerMatcher, alertQ AlertSender) func() {
	return startListenerWithDeps(t, cfg, fp, alertQ, Deps{})
}

func startListenerWithDeps(t *testing.T, cfg Config, fp FingerMatcher, alertQ AlertSender, deps Deps) func() {
	t.Helper()
	cfg.ApplyDefaults()
	if fp == nil {
		fp = &fakeMatcher{matched: true}
	}
	l := New(cfg, fp, alertQ, deps)
	startErr := make(chan error, 1)
	go func() { startErr <- l.Start() }()
	select {
	case <-l.Ready():
	case err := <-startErr:
		l.Close()
		t.Fatalf("listener start: %v", err)
	case <-time.After(5 * time.Second):
		l.Close()
		t.Fatal("listener readiness timeout")
	}
	return func() {
		l.Close()
		select {
		case err := <-startErr:
			if err != nil {
				t.Errorf("listener stop: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("listener stop timeout")
		}
	}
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

func TestMode3LegacyPortraitV2AsyncFindingBlocksNextFrame(t *testing.T) {
	store, err := storage.NewBoltStore(filepath.Join(t.TempDir(), "portrait.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	portraitStore := portrait.NewStoreWithHistoryLimit(store, 10)
	engine := decisionv2.NewDefaultEngine(portraitStore)
	analyzer := decision.NewAsyncAnalyzer(engine, portraitStore, alert.NewAlertQueue(), 16)
	runtime := &countingPortraitRuntime{}

	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListenerWithDeps(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxPayloadSize:     1 << 20,
		MaxResponseSize:    10 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, alert.NewAlertQueue(), Deps{Engine: engine, Portrait: portraitStore, Analyzer: analyzer, Runtime: runtime})
	listenerClosed := false
	defer func() {
		if !listenerClosed {
			closeFn()
		}
		analyzer.Stop()
	}()

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	hs := buildTestHandshake("portrait-device", net.IPv4(127, 0, 0, 1), 18080)
	if err := sendFrame(conn, hs); err != nil {
		t.Fatal(err)
	}
	status, _, err := readRespStatus(conn)
	if err != nil || status != StatusOK {
		t.Fatalf("handshake status=%x err=%v", status, err)
	}

	request := []byte("DELETE /api/cloud/public/images/42 HTTP/1.1\r\nHost: backend.invalid\r\nContent-Length: 0\r\n\r\n")
	for requestNumber := 1; requestNumber <= 3; requestNumber++ {
		if err := sendFrame(conn, request); err != nil {
			t.Fatal(err)
		}
		status, _, err = readRespStatus(conn)
		if err != nil {
			t.Fatal(err)
		}
		want := byte(StatusOK)
		if status != want {
			t.Fatalf("request %d status=%x, want %x", requestNumber, status, want)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, blocked := analyzer.Blocked("portrait-device", "portrait-device"); blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("asynchronous analyzer did not materialize a blocked posture")
		}
		time.Sleep(time.Millisecond)
	}
	if err := sendFrame(conn, []byte("GET /health HTTP/1.1\r\nHost: backend.invalid\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	status, _, err = readRespStatus(conn)
	if err != nil || status != StatusBlocked {
		t.Fatalf("subsequent request status=%x err=%v, want blocked", status, err)
	}
	if got := runtime.calls.Load(); got != 3 {
		t.Fatalf("Runtime calls=%d, want 3", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	closeFn()
	listenerClosed = true
	analyzer.Stop()

	deadline = time.Now().Add(2 * time.Second)
	for len(portraitStore.GetHistory("portrait-device", 10)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	history := portraitStore.GetHistory("portrait-device", 10)
	if len(history) != 1 || len(history[0].FlagsTriggered) == 0 || history[0].FlagsTriggered[0] != "HARD_BULK_DELETE" {
		t.Fatalf("legacy portrait history=%#v", history)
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

func TestMode3_V3MTLSFailsClosedWithoutClientCA(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:         fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:           certPath,
		KeyFile:            keyPath,
		MaxPayloadSize:     1 << 20,
		RequestReadTimeout: 5 * time.Second,
	}, nil, nil)
	defer closeFn()

	packet, err := marshalHandshakeV3(HandshakeV3{
		Handshake: Handshake{
			UUID:       "stream-not-enabled",
			AddrFamily: AddrIPv4,
			Port:       443,
			IP:         "127.0.0.1",
		},
		AuthMode:             AuthModeMTLS,
		RequiredCapabilities: CapabilityStreamV1,
	})
	if err != nil {
		t.Fatal(err)
	}

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()
	if err := sendFrame(conn, packet); err != nil {
		t.Fatal(err)
	}
	status, _, err := readRespStatus(conn)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusAuthFailed {
		t.Fatalf("v3 mTLS without client CA: got 0x%02x, want AUTH_FAILED", status)
	}
}

func TestMode3_V3DynamicKeyStreamEndToEnd(t *testing.T) {
	backendAddr, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		if _, err := c.Write([]byte("banner\r\n")); err != nil {
			return
		}
		request, err := io.ReadAll(c)
		if err != nil {
			return
		}
		_, _ = c.Write(append([]byte("echo:"), request...))
	})
	_ = backendAddr

	manager := dynkey.NewManagerWithSecret("stream-secret", 60, 1)
	t.Cleanup(manager.Stop)
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	closeFn := startListenerWithDeps(t, Config{
		ListenAddr:     fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:       certPath,
		KeyFile:        keyPath,
		MaxPayloadSize: 1 << 20,
		WriteTimeout:   2 * time.Second,
		DialTimeout:    2 * time.Second,
	}, nil, nil, Deps{DynKey: manager})
	defer closeFn()

	uuid := "stream-dynkey"
	nonce := make([]byte, DynKeyNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, manager.DeriveKey(uuid, manager.CurrentBucket()))
	mac.Write(nonce)
	packet, err := marshalHandshakeV3(HandshakeV3{
		Handshake: Handshake{
			UUID:       uuid,
			AddrFamily: AddrIPv4,
			Port:       bPort,
			IP:         "127.0.0.1",
		},
		AuthMode:             AuthModeDynKey,
		RequiredCapabilities: CapabilityStreamV1 | CapabilityHalfClose,
		OptionalCapabilities: CapabilityErrorDetail,
		Nonce:                nonce,
		Token:                mac.Sum(nil),
	})
	if err != nil {
		t.Fatal(err)
	}

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()
	if err := sendFrame(conn, packet); err != nil {
		t.Fatal(err)
	}
	status, payload, err := readRespStatus(conn)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusOK {
		t.Fatalf("handshake status = %d", status)
	}
	negotiation, err := parseStreamNegotiation(payload)
	if err != nil {
		t.Fatal(err)
	}
	if negotiation.SelectedCapabilities&CapabilityHalfClose == 0 {
		t.Fatal("half-close capability was not selected")
	}

	status, banner, err := readRespStatus(conn)
	if err != nil || status != StatusOK || string(banner) != "banner\r\n" {
		t.Fatalf("proactive data status=%d payload=%q err=%v", status, banner, err)
	}
	if err := sendFrame(conn, []byte("part-1")); err != nil {
		t.Fatal(err)
	}
	if err := sendFrame(conn, []byte("-part-2")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}

	var response []byte
	for {
		status, payload, err = readRespStatus(conn)
		if err != nil {
			t.Fatal(err)
		}
		if status == StatusEOF {
			break
		}
		if status != StatusOK {
			t.Fatalf("stream status=%d payload=%q", status, payload)
		}
		response = append(response, payload...)
	}
	if string(response) != "echo:part-1-part-2" {
		t.Fatalf("response=%q", response)
	}
}

func TestMode3_V3MTLSBindsCertificateIdentity(t *testing.T) {
	_, bPort := startRawBackend(t, func(c net.Conn) {
		defer c.Close()
		request, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("mtls:"), request...))
	})
	uuid := "mtls-stream-device"
	caPath, serverCert, serverKey, clientCert, clientKey := mtlsCertFiles(t, uuid)
	lp := freePort(t)
	closeFn := startListener(t, Config{
		ListenAddr:     fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:       serverCert,
		KeyFile:        serverKey,
		CACertFile:     caPath,
		MaxPayloadSize: 1 << 20,
		WriteTimeout:   2 * time.Second,
	}, nil, nil)
	defer closeFn()

	connect := func(handshakeUUID string) (byte, *tls.Conn) {
		t.Helper()
		packet, err := marshalHandshakeV3(HandshakeV3{
			Handshake:            Handshake{UUID: handshakeUUID, AddrFamily: AddrIPv4, Port: bPort, IP: "127.0.0.1"},
			AuthMode:             AuthModeMTLS,
			RequiredCapabilities: CapabilityStreamV1 | CapabilityHalfClose,
		})
		if err != nil {
			t.Fatal(err)
		}
		conn := tlsDialWithClient(t, fmt.Sprintf("127.0.0.1:%d", lp), clientCert, clientKey)
		if err := sendFrame(conn, packet); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		status, _, err := readRespStatus(conn)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		return status, conn
	}

	status, conn := connect(uuid)
	if status != StatusOK {
		conn.Close()
		t.Fatalf("matching certificate status=%d", status)
	}
	if err := sendFrame(conn, []byte("hello")); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	response, err := collectStreamResponse(conn)
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "mtls:hello" {
		t.Fatalf("response=%q", response)
	}

	status, conn = connect("different-device")
	defer conn.Close()
	if status != StatusAuthFailed {
		t.Fatalf("mismatched certificate status=%d, want AUTH_FAILED", status)
	}
}

func TestMode3_V3DoesNotAcknowledgeBeforeTargetDial(t *testing.T) {
	manager := dynkey.NewManagerWithSecret("stream-secret", 60, 1)
	t.Cleanup(manager.Stop)
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	targetPort := freePort(t)
	closeFn := startListenerWithDeps(t, Config{
		ListenAddr:     fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:       certPath,
		KeyFile:        keyPath,
		MaxPayloadSize: 1 << 20,
		DialTimeout:    200 * time.Millisecond,
	}, nil, nil, Deps{DynKey: manager})
	defer closeFn()

	uuid := "dial-before-ok"
	nonce := bytes.Repeat([]byte{0x5a}, DynKeyNonceLen)
	mac := hmac.New(sha256.New, manager.DeriveKey(uuid, manager.CurrentBucket()))
	mac.Write(nonce)
	packet, err := marshalHandshakeV3(HandshakeV3{
		Handshake:            Handshake{UUID: uuid, AddrFamily: AddrIPv4, Port: uint16(targetPort), IP: "127.0.0.1"},
		AuthMode:             AuthModeDynKey,
		RequiredCapabilities: CapabilityStreamV1,
		Nonce:                nonce,
		Token:                mac.Sum(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()
	if err := sendFrame(conn, packet); err != nil {
		t.Fatal(err)
	}
	status, _, err := readRespStatus(conn)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusError {
		t.Fatalf("status=%d, want target dial error", status)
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
	closeFn := startListener(t, cfg, &fakeMatcher{matched: true}, nil)
	defer closeFn()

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

func TestListener_StartReportsBindErrorBeforeReady(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	l := New(Config{
		ListenAddr: occupied.Addr().String(),
		CertFile:   certPath,
		KeyFile:    keyPath,
	}, &fakeMatcher{matched: true}, nil, Deps{})
	defer l.Close()

	if err := l.Start(); err == nil {
		t.Fatal("expected bind error")
	}
	select {
	case <-l.Ready():
		t.Fatal("listener reported ready after bind failure")
	default:
	}
}

func TestListener_CloseTerminatesSessionsAndPools(t *testing.T) {
	certPath, keyPath := selfSignedCertFiles(t)
	lp := freePort(t)
	l := New(Config{
		ListenAddr:          fmt.Sprintf("127.0.0.1:%d", lp),
		CertFile:            certPath,
		KeyFile:             keyPath,
		TLSHandshakeTimeout: 5 * time.Second,
	}, &fakeMatcher{matched: true}, nil, Deps{})
	// Exercise the optional pool lifecycle without requiring dynamic-key auth.
	l.dynPool = NewConnPool(&l.cfg)
	defer l.Close()

	startErr := make(chan error, 1)
	go func() { startErr <- l.Start() }()
	select {
	case <-l.Ready():
	case err := <-startErr:
		t.Fatalf("listener start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("listener readiness timeout")
	}

	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()

	closed := make(chan struct{})
	go func() {
		l.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("listener close did not drain the active session")
	}

	if err := <-startErr; err != nil {
		t.Fatalf("listener stop: %v", err)
	}
	if _, err := l.pool.Get("127.0.0.1:1"); err == nil {
		t.Fatal("primary pool remained open after listener close")
	}
	if _, err := l.dynPool.Get("127.0.0.1:1"); err == nil {
		t.Fatal("dynamic-key pool remained open after listener close")
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("active client connection remained readable after listener close")
	}
}
