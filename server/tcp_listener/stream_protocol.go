package tcplistener

import (
	"encoding/binary"
	"fmt"
	"net"
)

type StreamCapabilities uint32

const (
	CapabilityStreamV1 StreamCapabilities = 1 << iota
	CapabilityHalfClose
	CapabilityErrorDetail
)

const (
	SupportedStreamCapabilities      = CapabilityStreamV1 | CapabilityHalfClose | CapabilityErrorDetail
	StreamTransportVersion      byte = 0x01
	streamNegotiationSize            = 2 + 1 + 4 + 4
)

// HandshakeV3 negotiates Stream V1 without changing the v1/v2 legacy parser.
// Listener integration is deliberately deferred until StreamSession exists.
type HandshakeV3 struct {
	Handshake
	AuthMode             byte
	RequiredCapabilities StreamCapabilities
	OptionalCapabilities StreamCapabilities
	Nonce                []byte
	Token                []byte
}

type StreamNegotiation struct {
	TransportVersion     byte
	SelectedCapabilities StreamCapabilities
	MaxChunkSize         uint32
}

func marshalHandshakeV3(hs HandshakeV3) ([]byte, error) {
	if len(hs.UUID) == 0 {
		return nil, fmt.Errorf("uuid is empty")
	}
	if len(hs.UUID) > MaxUUIDLen {
		return nil, fmt.Errorf("uuid too long: %d (limit %d)", len(hs.UUID), MaxUUIDLen)
	}
	if hs.Port == 0 {
		return nil, fmt.Errorf("target port is zero")
	}

	ip := net.ParseIP(hs.IP)
	if ip == nil {
		return nil, fmt.Errorf("invalid target IP: %q", hs.IP)
	}
	var rawIP []byte
	switch hs.AddrFamily {
	case AddrIPv4:
		rawIP = ip.To4()
		if rawIP == nil {
			return nil, fmt.Errorf("target is not IPv4: %q", hs.IP)
		}
	case AddrIPv6:
		rawIP = ip.To16()
		if rawIP == nil || ip.To4() != nil {
			return nil, fmt.Errorf("target is not IPv6: %q", hs.IP)
		}
	default:
		return nil, fmt.Errorf("unknown addr family: %d", hs.AddrFamily)
	}

	authData, err := marshalV3AuthData(hs)
	if err != nil {
		return nil, err
	}
	if len(authData) > int(^uint16(0)) {
		return nil, fmt.Errorf("v3 auth data too large: %d", len(authData))
	}

	packet := make([]byte, 0, 4+len(hs.UUID)+1+2+len(rawIP)+1+4+4+2+len(authData))
	packet = append(packet, Magic0, Magic1, VersionV3, byte(len(hs.UUID)))
	packet = append(packet, hs.UUID...)
	packet = append(packet, hs.AddrFamily)
	var scalar [4]byte
	binary.BigEndian.PutUint16(scalar[:2], hs.Port)
	packet = append(packet, scalar[:2]...)
	packet = append(packet, rawIP...)
	packet = append(packet, hs.AuthMode)
	binary.BigEndian.PutUint32(scalar[:], uint32(hs.RequiredCapabilities))
	packet = append(packet, scalar[:]...)
	binary.BigEndian.PutUint32(scalar[:], uint32(hs.OptionalCapabilities))
	packet = append(packet, scalar[:]...)
	binary.BigEndian.PutUint16(scalar[:2], uint16(len(authData)))
	packet = append(packet, scalar[:2]...)
	packet = append(packet, authData...)
	return packet, nil
}

func marshalV3AuthData(hs HandshakeV3) ([]byte, error) {
	switch hs.AuthMode {
	case AuthModeMTLS:
		if len(hs.Nonce) != 0 || len(hs.Token) != 0 {
			return nil, fmt.Errorf("v3 mtls auth data must be empty")
		}
		return nil, nil
	case AuthModeDynKey:
		if len(hs.Nonce) != DynKeyNonceLen {
			return nil, fmt.Errorf("v3 invalid nonce length: %d (expected %d)", len(hs.Nonce), DynKeyNonceLen)
		}
		if len(hs.Token) != DynKeyTokenLen {
			return nil, fmt.Errorf("v3 invalid token length: %d (expected %d)", len(hs.Token), DynKeyTokenLen)
		}
		data := make([]byte, 2+len(hs.Nonce)+2+len(hs.Token))
		binary.BigEndian.PutUint16(data[:2], uint16(len(hs.Nonce)))
		copy(data[2:], hs.Nonce)
		off := 2 + len(hs.Nonce)
		binary.BigEndian.PutUint16(data[off:off+2], uint16(len(hs.Token)))
		copy(data[off+2:], hs.Token)
		return data, nil
	default:
		return nil, fmt.Errorf("v3 unsupported auth mode: %d", hs.AuthMode)
	}
}

func parseHandshakeV3(data []byte) (*HandshakeV3, error) {
	common, _, off, err := parseHandshakeCommon(data, VersionV3)
	if err != nil {
		return nil, err
	}
	if off+1+4+4+2 > len(data) {
		return nil, fmt.Errorf("v3 extension too short")
	}

	hs := &HandshakeV3{Handshake: common}
	hs.AuthMode = data[off]
	off++
	if hs.AuthMode != AuthModeMTLS && hs.AuthMode != AuthModeDynKey {
		return nil, fmt.Errorf("v3 unsupported auth mode: %d", hs.AuthMode)
	}
	hs.RequiredCapabilities = StreamCapabilities(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	hs.OptionalCapabilities = StreamCapabilities(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	authDataLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if off+authDataLen > len(data) {
		return nil, fmt.Errorf("v3 auth data overflows packet")
	}
	authData := data[off : off+authDataLen]
	off += authDataLen
	if off != len(data) {
		return nil, fmt.Errorf("v3 trailing bytes: %d", len(data)-off)
	}
	if err := parseV3AuthData(hs, authData); err != nil {
		return nil, err
	}
	return hs, nil
}

func parseV3AuthData(hs *HandshakeV3, data []byte) error {
	switch hs.AuthMode {
	case AuthModeMTLS:
		if len(data) != 0 {
			return fmt.Errorf("v3 mtls auth data must be empty")
		}
		return nil
	case AuthModeDynKey:
		if len(data) < 2 {
			return fmt.Errorf("v3 missing nonce length")
		}
		nonceLen := int(binary.BigEndian.Uint16(data[:2]))
		if nonceLen != DynKeyNonceLen {
			return fmt.Errorf("v3 invalid nonce length: %d (expected %d)", nonceLen, DynKeyNonceLen)
		}
		off := 2
		if off+nonceLen+2 > len(data) {
			return fmt.Errorf("v3 nonce overflows auth data")
		}
		hs.Nonce = append([]byte(nil), data[off:off+nonceLen]...)
		off += nonceLen
		tokenLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if tokenLen != DynKeyTokenLen {
			return fmt.Errorf("v3 invalid token length: %d (expected %d)", tokenLen, DynKeyTokenLen)
		}
		if off+tokenLen != len(data) {
			return fmt.Errorf("v3 token length does not consume auth data")
		}
		hs.Token = append([]byte(nil), data[off:off+tokenLen]...)
		return nil
	default:
		return fmt.Errorf("v3 unsupported auth mode: %d", hs.AuthMode)
	}
}

func negotiateStreamV1(hs *HandshakeV3, supported StreamCapabilities, maxChunkSize uint32) (*StreamNegotiation, error) {
	if hs == nil {
		return nil, fmt.Errorf("v3 handshake is nil")
	}
	if hs.RequiredCapabilities&CapabilityStreamV1 == 0 {
		return nil, fmt.Errorf("STREAM_V1 must be required")
	}
	unsupported := hs.RequiredCapabilities &^ supported
	if unsupported != 0 {
		return nil, fmt.Errorf("unsupported required capabilities: 0x%08x", uint32(unsupported))
	}
	if maxChunkSize == 0 {
		return nil, fmt.Errorf("max chunk size must be positive")
	}
	selected := hs.RequiredCapabilities | (hs.OptionalCapabilities & supported)
	return &StreamNegotiation{
		TransportVersion:     StreamTransportVersion,
		SelectedCapabilities: selected,
		MaxChunkSize:         maxChunkSize,
	}, nil
}

func marshalStreamNegotiation(n StreamNegotiation) ([]byte, error) {
	if n.TransportVersion != StreamTransportVersion {
		return nil, fmt.Errorf("unsupported transport version: %d", n.TransportVersion)
	}
	if n.SelectedCapabilities&CapabilityStreamV1 == 0 {
		return nil, fmt.Errorf("STREAM_V1 was not selected")
	}
	if n.MaxChunkSize == 0 {
		return nil, fmt.Errorf("max chunk size must be positive")
	}
	payload := make([]byte, streamNegotiationSize)
	payload[0], payload[1] = Magic0, Magic1
	payload[2] = n.TransportVersion
	binary.BigEndian.PutUint32(payload[3:7], uint32(n.SelectedCapabilities))
	binary.BigEndian.PutUint32(payload[7:11], n.MaxChunkSize)
	return payload, nil
}

func parseStreamNegotiation(payload []byte) (*StreamNegotiation, error) {
	if len(payload) != streamNegotiationSize {
		return nil, fmt.Errorf("invalid negotiation payload length: %d", len(payload))
	}
	if payload[0] != Magic0 || payload[1] != Magic1 {
		return nil, fmt.Errorf("invalid negotiation magic")
	}
	n := &StreamNegotiation{
		TransportVersion:     payload[2],
		SelectedCapabilities: StreamCapabilities(binary.BigEndian.Uint32(payload[3:7])),
		MaxChunkSize:         binary.BigEndian.Uint32(payload[7:11]),
	}
	if n.TransportVersion != StreamTransportVersion {
		return nil, fmt.Errorf("unsupported transport version: %d", n.TransportVersion)
	}
	if n.SelectedCapabilities&CapabilityStreamV1 == 0 {
		return nil, fmt.Errorf("STREAM_V1 was not selected")
	}
	if n.MaxChunkSize == 0 {
		return nil, fmt.Errorf("max chunk size must be positive")
	}
	return n, nil
}

func validateStreamNegotiation(hs *HandshakeV3, n *StreamNegotiation) error {
	if hs == nil || n == nil {
		return fmt.Errorf("handshake and negotiation are required")
	}
	offered := hs.RequiredCapabilities | hs.OptionalCapabilities
	if n.SelectedCapabilities&hs.RequiredCapabilities != hs.RequiredCapabilities {
		return fmt.Errorf("required capabilities were not selected")
	}
	if unexpected := n.SelectedCapabilities &^ offered; unexpected != 0 {
		return fmt.Errorf("server selected unoffered capabilities: 0x%08x", uint32(unexpected))
	}
	return nil
}
