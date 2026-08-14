package tcplistener

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func buildFrame(payload []byte) []byte {
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	return buf
}

func TestReadFrame_HappyPath(t *testing.T) {
	payload := []byte("hello")
	frame := buildFrame(payload)
	got, err := readFrame(bytes.NewReader(frame), 1<<20)
	if err != nil {
		t.Fatalf("readFrame error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestReadFrame_PayloadTooLarge(t *testing.T) {
	frame := make([]byte, 4)
	binary.BigEndian.PutUint32(frame, 10)
	_, err := readFrame(bytes.NewReader(frame), 5)
	if err == nil {
		t.Fatalf("expected payload too large error")
	}
}

func TestWriteRespFrame_Roundtrip(t *testing.T) {
	var buf bytes.Buffer
	resp := []byte("OK")
	if err := writeRespFrame(&buf, StatusOK, resp); err != nil {
		t.Fatalf("writeRespFrame: %v", err)
	}
	status := buf.Next(1)[0]
	if status != StatusOK {
		t.Fatalf("status: %x", status)
	}
	var n uint32
	binary.Read(&buf, binary.BigEndian, &n)
	if int(n) != len(resp) {
		t.Fatalf("len: %d", n)
	}
	rest, _ := io.ReadAll(&buf)
	if !bytes.Equal(rest, resp) {
		t.Fatalf("payload mismatch")
	}
}

func buildHandshake(uuid string, family byte, port uint16, ip net.IP) []byte {
	var b []byte
	b = append(b, Magic0, Magic1, Version)
	b = append(b, byte(len(uuid)))
	b = append(b, []byte(uuid)...)
	b = append(b, family)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	b = append(b, portBuf...)
	if family == AddrIPv4 {
		b = append(b, ip.To4()...)
	} else {
		b = append(b, ip.To16()...)
	}
	return b
}

func TestParseHandshake_IPv4_OK(t *testing.T) {
	pkt := buildHandshake("dev-1", AddrIPv4, 8080, net.IPv4(127, 0, 0, 1))
	hs, err := parseHandshake(pkt)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if hs.UUID != "dev-1" || hs.IP != "127.0.0.1" || hs.Port != 8080 {
		t.Fatalf("unexpected: %+v", hs)
	}
}

func TestParseHandshake_BadMagic(t *testing.T) {
	pkt := []byte{0x00, 0x00, Version, 3, 'a', 'b', 'c', AddrIPv4, 0, 80, 127, 0, 0, 1}
	_, err := parseHandshake(pkt)
	if err == nil {
		t.Fatalf("expected bad magic error")
	}
}

func TestParseHandshake_UUIDOverflow(t *testing.T) {
	pkt := []byte{Magic0, Magic1, Version, 200}
	_, err := parseHandshake(pkt)
	if err == nil {
		t.Fatalf("expected uuid overflow")
	}
}

func TestParseHandshake_IPv6_Truncated(t *testing.T) {
	uuid := "x"
	var pkt []byte
	pkt = append(pkt, Magic0, Magic1, Version)
	pkt = append(pkt, byte(len(uuid)))
	pkt = append(pkt, []byte(uuid)...)
	pkt = append(pkt, AddrIPv6, 0, 1, 1, 2, 3)
	_, err := parseHandshake(pkt)
	if err == nil {
		t.Fatalf("expected ipv6 addr too short")
	}
}

// ============================================================
// v2 握手包测试
// ============================================================

func buildHandshakeV2(uuid string, family byte, port uint16, ip net.IP,
	authMode byte, nonce, token []byte) []byte {
	var b []byte
	b = append(b, Magic0, Magic1, VersionV2) // Version = 0x02
	b = append(b, byte(len(uuid)))
	b = append(b, []byte(uuid)...)
	b = append(b, family)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	b = append(b, portBuf...)
	if family == AddrIPv4 {
		b = append(b, ip.To4()...)
	} else {
		b = append(b, ip.To16()...)
	}
	// AuthMode
	b = append(b, authMode)
	// NonceLen(2) + Nonce(32)
	nonceLenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(nonceLenBuf, uint16(len(nonce)))
	b = append(b, nonceLenBuf...)
	b = append(b, nonce...)
	// TokenLen(2) + Token(32)
	tokenLenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(tokenLenBuf, uint16(len(token)))
	b = append(b, tokenLenBuf...)
	b = append(b, token...)
	return b
}

func TestParseHandshakeExtended_V1(t *testing.T) {
	pkt := buildHandshake("dev-1", AddrIPv4, 8080, net.IPv4(127, 0, 0, 1))
	hs, err := parseHandshakeExtended(pkt)
	if err != nil {
		t.Fatalf("parse v1: %v", err)
	}
	if hs.Version != Version {
		t.Fatalf("version: %d", hs.Version)
	}
	if hs.AuthMode != AuthModeMTLS {
		t.Fatalf("auth mode should default to mtls")
	}
	if hs.UUID != "dev-1" || hs.IP != "127.0.0.1" || hs.Port != 8080 {
		t.Fatalf("unexpected: %+v", hs.Handshake)
	}
}

func TestParseHandshakeExtended_V2_DynKey(t *testing.T) {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	token := make([]byte, 32)
	for i := range token {
		token[i] = byte(i + 32)
	}

	pkt := buildHandshakeV2("dev-2", AddrIPv4, 9090, net.IPv4(10, 0, 0, 1),
		AuthModeDynKey, nonce, token)

	hs, err := parseHandshakeExtended(pkt)
	if err != nil {
		t.Fatalf("parse v2: %v", err)
	}
	if hs.Version != VersionV2 {
		t.Fatalf("version: %d", hs.Version)
	}
	if hs.AuthMode != AuthModeDynKey {
		t.Fatalf("auth mode: %d", hs.AuthMode)
	}
	if hs.UUID != "dev-2" {
		t.Fatalf("uuid: %s", hs.UUID)
	}
	if hs.IP != "10.0.0.1" || hs.Port != 9090 {
		t.Fatalf("addr: %s:%d", hs.IP, hs.Port)
	}
	if !bytes.Equal(hs.Nonce, nonce) {
		t.Fatal("nonce mismatch")
	}
	if !bytes.Equal(hs.Token, token) {
		t.Fatal("token mismatch")
	}
}

func TestParseHandshakeExtended_V2_InvalidNonceLen(t *testing.T) {
	nonce := make([]byte, 32)
	token := make([]byte, 32)

	// 构造 nonce 长度为 16（不合法）
	var pkt []byte
	pkt = append(pkt, Magic0, Magic1, VersionV2)
	pkt = append(pkt, byte(len("dev")))
	pkt = append(pkt, []byte("dev")...)
	pkt = append(pkt, AddrIPv4, 0, 80, 127, 0, 0, 1)
	pkt = append(pkt, AuthModeDynKey)
	// nonce length = 16 (invalid)
	nonceLenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(nonceLenBuf, 16)
	pkt = append(pkt, nonceLenBuf...)
	pkt = append(pkt, nonce[:16]...)
	// token length = 32
	tokenLenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(tokenLenBuf, 32)
	pkt = append(pkt, tokenLenBuf...)
	pkt = append(pkt, token...)

	_, err := parseHandshakeExtended(pkt)
	if err == nil {
		t.Fatal("expected invalid nonce length error")
	}
}

func TestParseHandshakeExtended_V2_TooShort(t *testing.T) {
	_, err := parseHandshakeExtended([]byte{0x54, 0x48})
	if err == nil {
		t.Fatal("expected too short error")
	}
}

func TestParseHandshakeExtended_UnsupportedVersion(t *testing.T) {
	pkt := []byte{Magic0, Magic1, 0x99, 3, 'a', 'b', 'c', AddrIPv4, 0, 80, 127, 0, 0, 1}
	_, err := parseHandshakeExtended(pkt)
	if err == nil {
		t.Fatal("expected unsupported version error")
	}
}

func TestAuthModeStr(t *testing.T) {
	if authModeStr(AuthModeMTLS) != "mtls" {
		t.Fatal("expected mtls")
	}
	if authModeStr(AuthModeDynKey) != "dynkey" {
		t.Fatal("expected dynkey")
	}
	if authModeStr(0xFF) != "unknown" {
		t.Fatal("expected unknown for unsupported auth mode")
	}
}

func TestParseHandshakeExtended_StrictLegacyValidation(t *testing.T) {
	t.Run("v1 empty UUID", func(t *testing.T) {
		pkt := []byte{Magic0, Magic1, Version, 0, AddrIPv4, 0, 80, 127, 0, 0, 1}
		if _, err := parseHandshakeExtended(pkt); err == nil {
			t.Fatal("expected empty UUID error")
		}
	})

	t.Run("v1 zero port", func(t *testing.T) {
		pkt := buildHandshake("device", AddrIPv4, 0, net.IPv4(127, 0, 0, 1))
		if _, err := parseHandshakeExtended(pkt); err == nil {
			t.Fatal("expected zero port error")
		}
	})

	t.Run("v1 trailing bytes", func(t *testing.T) {
		pkt := buildHandshake("device", AddrIPv4, 80, net.IPv4(127, 0, 0, 1))
		pkt = append(pkt, 0xaa)
		if _, err := parseHandshakeExtended(pkt); err == nil {
			t.Fatal("expected trailing bytes error")
		}
	})

	t.Run("v2 unknown auth mode", func(t *testing.T) {
		pkt := buildHandshakeV2(
			"device", AddrIPv4, 80, net.IPv4(127, 0, 0, 1),
			0xff, make([]byte, DynKeyNonceLen), make([]byte, DynKeyTokenLen),
		)
		if _, err := parseHandshakeExtended(pkt); err == nil {
			t.Fatal("expected unknown auth mode error")
		}
	})

	t.Run("v2 trailing bytes", func(t *testing.T) {
		pkt := buildHandshakeV2(
			"device", AddrIPv4, 80, net.IPv4(127, 0, 0, 1),
			AuthModeDynKey, make([]byte, DynKeyNonceLen), make([]byte, DynKeyTokenLen),
		)
		pkt = append(pkt, 0xaa)
		if _, err := parseHandshakeExtended(pkt); err == nil {
			t.Fatal("expected trailing bytes error")
		}
	})
}
