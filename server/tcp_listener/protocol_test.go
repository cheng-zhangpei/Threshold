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
