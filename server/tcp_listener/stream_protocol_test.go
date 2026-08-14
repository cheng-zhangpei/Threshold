package tcplistener

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

func TestHandshakeV3_MTLSRoundTrip(t *testing.T) {
	want := HandshakeV3{
		Handshake: Handshake{
			UUID:       "stream-device",
			AddrFamily: AddrIPv4,
			Port:       8443,
			IP:         "10.20.30.40",
		},
		AuthMode:             AuthModeMTLS,
		RequiredCapabilities: CapabilityStreamV1,
		OptionalCapabilities: CapabilityHalfClose | StreamCapabilities(1<<31),
	}

	packet, err := marshalHandshakeV3(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := parseHandshakeV3(packet)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.UUID != want.UUID || got.IP != want.IP || got.Port != want.Port {
		t.Fatalf("common fields mismatch: %+v", got.Handshake)
	}
	if got.Target != "10.20.30.40:8443" {
		t.Fatalf("target: %s", got.Target)
	}
	if got.AuthMode != AuthModeMTLS || len(got.Nonce) != 0 || len(got.Token) != 0 {
		t.Fatalf("unexpected auth fields: %+v", got)
	}
	if got.RequiredCapabilities != want.RequiredCapabilities || got.OptionalCapabilities != want.OptionalCapabilities {
		t.Fatalf("capabilities mismatch: required=%x optional=%x",
			got.RequiredCapabilities, got.OptionalCapabilities)
	}
}

func TestHandshakeV3_DynamicKeyIPv6RoundTrip(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x11}, DynKeyNonceLen)
	token := bytes.Repeat([]byte{0x22}, DynKeyTokenLen)
	want := HandshakeV3{
		Handshake: Handshake{
			UUID:       "dyn-stream-device",
			AddrFamily: AddrIPv6,
			Port:       6379,
			IP:         "2001:db8::10",
		},
		AuthMode:             AuthModeDynKey,
		RequiredCapabilities: CapabilityStreamV1 | CapabilityHalfClose,
		OptionalCapabilities: CapabilityErrorDetail,
		Nonce:                nonce,
		Token:                token,
	}

	packet, err := marshalHandshakeV3(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := parseHandshakeV3(packet)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.IP != "2001:db8::10" || got.Target != "[2001:db8::10]:6379" {
		t.Fatalf("IPv6 target mismatch: ip=%s target=%s", got.IP, got.Target)
	}
	if !bytes.Equal(got.Nonce, nonce) || !bytes.Equal(got.Token, token) {
		t.Fatal("dynamic-key fields mismatch")
	}
}

func TestHandshakeV3_IsNotAcceptedByLegacyParser(t *testing.T) {
	packet, err := marshalHandshakeV3(HandshakeV3{
		Handshake:            Handshake{UUID: "v3", AddrFamily: AddrIPv4, Port: 80, IP: "127.0.0.1"},
		AuthMode:             AuthModeMTLS,
		RequiredCapabilities: CapabilityStreamV1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseHandshakeExtended(packet); err == nil {
		t.Fatal("legacy parser accepted a v3 handshake")
	}
}

func TestHandshakeV3_StrictValidation(t *testing.T) {
	valid := HandshakeV3{
		Handshake:            Handshake{UUID: "v3", AddrFamily: AddrIPv4, Port: 80, IP: "127.0.0.1"},
		AuthMode:             AuthModeMTLS,
		RequiredCapabilities: CapabilityStreamV1,
	}

	t.Run("empty UUID", func(t *testing.T) {
		bad := valid
		bad.UUID = ""
		if _, err := marshalHandshakeV3(bad); err == nil {
			t.Fatal("expected empty UUID error")
		}
	})

	t.Run("zero port", func(t *testing.T) {
		bad := valid
		bad.Port = 0
		if _, err := marshalHandshakeV3(bad); err == nil {
			t.Fatal("expected zero port error")
		}
	})

	t.Run("unknown auth mode", func(t *testing.T) {
		bad := valid
		bad.AuthMode = 0xff
		if _, err := marshalHandshakeV3(bad); err == nil {
			t.Fatal("expected auth mode error")
		}
	})

	t.Run("mtls auth data", func(t *testing.T) {
		bad := valid
		bad.Nonce = []byte{1}
		if _, err := marshalHandshakeV3(bad); err == nil {
			t.Fatal("expected mTLS auth data error")
		}
	})

	t.Run("dynamic key length", func(t *testing.T) {
		bad := valid
		bad.AuthMode = AuthModeDynKey
		bad.Nonce = make([]byte, DynKeyNonceLen-1)
		bad.Token = make([]byte, DynKeyTokenLen)
		if _, err := marshalHandshakeV3(bad); err == nil {
			t.Fatal("expected dynamic-key length error")
		}
	})

	t.Run("trailing bytes", func(t *testing.T) {
		packet, err := marshalHandshakeV3(valid)
		if err != nil {
			t.Fatal(err)
		}
		packet = append(packet, 0xaa)
		if _, err := parseHandshakeV3(packet); err == nil {
			t.Fatal("expected trailing bytes error")
		}
	})
}

func TestNegotiateStreamV1(t *testing.T) {
	hs := &HandshakeV3{
		RequiredCapabilities: CapabilityStreamV1 | CapabilityHalfClose,
		OptionalCapabilities: CapabilityErrorDetail | StreamCapabilities(1<<31),
	}
	n, err := negotiateStreamV1(hs, CapabilityStreamV1|CapabilityHalfClose, MaxPayloadSize)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	want := CapabilityStreamV1 | CapabilityHalfClose
	if n.SelectedCapabilities != want {
		t.Fatalf("selected=%08x want=%08x", n.SelectedCapabilities, want)
	}
	if n.MaxChunkSize != MaxPayloadSize {
		t.Fatalf("max chunk=%d", n.MaxChunkSize)
	}

	payload, err := marshalStreamNegotiation(*n)
	if err != nil {
		t.Fatalf("marshal negotiation: %v", err)
	}
	parsed, err := parseStreamNegotiation(payload)
	if err != nil {
		t.Fatalf("parse negotiation: %v", err)
	}
	if err := validateStreamNegotiation(hs, parsed); err != nil {
		t.Fatalf("validate negotiation: %v", err)
	}
}

func TestNegotiateStreamV1_RejectsUnsupportedRequiredCapability(t *testing.T) {
	hs := &HandshakeV3{
		RequiredCapabilities: CapabilityStreamV1 | StreamCapabilities(1<<31),
	}
	if _, err := negotiateStreamV1(hs, SupportedStreamCapabilities, MaxPayloadSize); err == nil {
		t.Fatal("expected unsupported required capability error")
	}
}

func TestNegotiateStreamV1_RequiresStreamCapability(t *testing.T) {
	hs := &HandshakeV3{RequiredCapabilities: CapabilityHalfClose}
	if _, err := negotiateStreamV1(hs, SupportedStreamCapabilities, MaxPayloadSize); err == nil {
		t.Fatal("expected missing STREAM_V1 error")
	}
}

func TestValidateStreamNegotiation_RejectsUnofferedCapability(t *testing.T) {
	hs := &HandshakeV3{RequiredCapabilities: CapabilityStreamV1}
	n := &StreamNegotiation{
		TransportVersion:     StreamTransportVersion,
		SelectedCapabilities: CapabilityStreamV1 | CapabilityHalfClose,
		MaxChunkSize:         MaxPayloadSize,
	}
	if err := validateStreamNegotiation(hs, n); err == nil {
		t.Fatal("expected unoffered capability error")
	}
}

type limitedWriter struct {
	buf bytes.Buffer
	max int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.buf.Write(p)
}

func TestWriteRespFrame_HandlesShortWrites(t *testing.T) {
	w := &limitedWriter{max: 2}
	payload := []byte("stream payload")
	if err := writeRespFrame(w, StatusOK, payload); err != nil {
		t.Fatalf("write response: %v", err)
	}
	want := append([]byte{StatusOK, 0, 0, 0, byte(len(payload))}, payload...)
	if !bytes.Equal(w.buf.Bytes(), want) {
		t.Fatalf("frame mismatch: got=%x want=%x", w.buf.Bytes(), want)
	}
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestWriteFull_RejectsNoProgress(t *testing.T) {
	if err := writeFull(zeroWriter{}, []byte("x")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("got %v, want io.ErrShortWrite", err)
	}
}

func TestHandshakeV3_IPValidation(t *testing.T) {
	tests := []struct {
		name   string
		family byte
		ip     string
	}{
		{name: "bad ip", family: AddrIPv4, ip: "not-an-ip"},
		{name: "IPv6 as IPv4", family: AddrIPv4, ip: "2001:db8::1"},
		{name: "IPv4 as IPv6", family: AddrIPv6, ip: net.IPv4(127, 0, 0, 1).String()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := marshalHandshakeV3(HandshakeV3{
				Handshake:            Handshake{UUID: "v3", AddrFamily: tt.family, Port: 443, IP: tt.ip},
				AuthMode:             AuthModeMTLS,
				RequiredCapabilities: CapabilityStreamV1,
			})
			if err == nil {
				t.Fatal("expected IP validation error")
			}
		})
	}
}
