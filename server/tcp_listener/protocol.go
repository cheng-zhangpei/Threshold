package tcplistener

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// 二进制协议常量，与 libthreshold.so 保持一致
const (
	Magic0  byte = 0x54 // 'T'
	Magic1  byte = 0x48 // 'H'
	Version byte = 0x01

	VersionV2 byte = 0x02 // 动态密钥握手包版本
	VersionV3 byte = 0x03 // Stream V1 能力协商版本

	AddrIPv4 byte = 0x01
	AddrIPv6 byte = 0x02

	StatusOK         byte = 0x00
	StatusBlocked    byte = 0x01
	StatusLimited    byte = 0x02
	StatusError      byte = 0x03 // 网络/上游错误（区别于安全阻断）
	StatusAuthFailed byte = 0x04 // 动态密钥验证失败
	StatusEOF        byte = 0x05 // Stream V1 上游读方向正常结束

	MaxPayloadSize = 1 << 20 // 1MB
	MaxUUIDLen     = 64

	// 动态密钥认证模式常量
	AuthModeMTLS   byte = 0x00 // mTLS（现有）
	AuthModeDynKey byte = 0x01 // 动态密钥（新增）

	// 动态密钥字段长度
	DynKeyNonceLen = 32
	DynKeyTokenLen = 32
)

// Handshake 解析后的握手包
// Version 0x01（mTLS 模式）
type Handshake struct {
	UUID       string
	AddrFamily byte
	Port       uint16
	IP         string
	Target     string // "ip:port"
}

// HandshakeV2 v2 握手包扩展结构
// Version 0x02（动态密钥模式），内嵌 Handshake
type HandshakeV2 struct {
	Handshake
	Version  byte
	AuthMode byte
	Nonce    []byte // 32 字节随机值
	Token    []byte // 32 字节 HMAC-SHA256(session_key, nonce)
}

// authModeStr 返回认证模式的字符串表示
func authModeStr(mode byte) string {
	switch mode {
	case AuthModeMTLS:
		return "mtls"
	case AuthModeDynKey:
		return "dynkey"
	default:
		return "unknown"
	}
}

// readFrame 读取客户端发来的帧: [4字节BE长度][payload]
// 用于读取握手包和后续请求帧（两者格式相同）
func readFrame(r io.Reader, maxPayloadSize int) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, fmt.Errorf("read frame length: %w", err)
	}
	if n > uint32(maxPayloadSize) {
		return nil, fmt.Errorf("payload too large: %d bytes (limit %d)", n, maxPayloadSize)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("read frame payload: %w", err)
	}
	return buf, nil
}

// writeRespFrame 写回响应帧: [status:1字节][4字节BE长度][payload]
// 与客户端 frame_recv() 的格式对应
func writeRespFrame(w io.Writer, status byte, payload []byte) error {
	buf := make([]byte, 1+4+len(payload))
	buf[0] = status
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	return writeFull(w, buf)
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func parseHandshakeCommon(data []byte, allowedVersions ...byte) (Handshake, byte, int, error) {
	if len(data) < 4 {
		return Handshake{}, 0, 0, fmt.Errorf("handshake too short: %d bytes", len(data))
	}
	if data[0] != Magic0 || data[1] != Magic1 {
		return Handshake{}, 0, 0, fmt.Errorf("bad magic: 0x%02x 0x%02x", data[0], data[1])
	}

	version := data[2]
	allowed := false
	for _, candidate := range allowedVersions {
		if version == candidate {
			allowed = true
			break
		}
	}
	if !allowed {
		return Handshake{}, 0, 0, fmt.Errorf("unsupported version: %d", version)
	}

	off := 3
	uuidLen := int(data[off])
	off++
	if uuidLen == 0 {
		return Handshake{}, 0, 0, fmt.Errorf("uuid is empty")
	}
	if uuidLen > MaxUUIDLen {
		return Handshake{}, 0, 0, fmt.Errorf("uuid too long: %d (limit %d)", uuidLen, MaxUUIDLen)
	}
	if off+uuidLen > len(data) {
		return Handshake{}, 0, 0, fmt.Errorf("uuid overflows packet")
	}
	uuid := string(data[off : off+uuidLen])
	off += uuidLen

	if off >= len(data) {
		return Handshake{}, 0, 0, fmt.Errorf("missing addr family")
	}
	family := data[off]
	off++
	if off+2 > len(data) {
		return Handshake{}, 0, 0, fmt.Errorf("missing port")
	}
	port := binary.BigEndian.Uint16(data[off : off+2])
	off += 2
	if port == 0 {
		return Handshake{}, 0, 0, fmt.Errorf("target port is zero")
	}

	var ip string
	switch family {
	case AddrIPv4:
		if off+4 > len(data) {
			return Handshake{}, 0, 0, fmt.Errorf("ipv4 addr too short")
		}
		ip = net.IP(data[off : off+4]).String()
		off += 4
	case AddrIPv6:
		if off+16 > len(data) {
			return Handshake{}, 0, 0, fmt.Errorf("ipv6 addr too short")
		}
		ip = net.IP(data[off : off+16]).String()
		off += 16
	default:
		return Handshake{}, 0, 0, fmt.Errorf("unknown addr family: %d", family)
	}

	return Handshake{
		UUID:       uuid,
		AddrFamily: family,
		Port:       port,
		IP:         ip,
		Target:     net.JoinHostPort(ip, fmt.Sprintf("%d", port)),
	}, version, off, nil
}

// parseHandshakeExtended 统一入口，根据 Version 字段自动判断 v1/v2
//
// v1 握手包:
//
//	Magic(2) + 0x01(1) + UUIDLen(1) + UUID + AddrFamily(1) + Port(2) + IP(4/16)
//
// v2 握手包:
//
//	Magic(2) + 0x02(1) + UUIDLen(1) + UUID + AddrFamily(1) + Port(2) + IP(4/16)
//	+ AuthMode(1) + NonceLen(2 BE) + Nonce(32) + TokenLen(2 BE) + Token(32)
func parseHandshakeExtended(data []byte) (*HandshakeV2, error) {
	common, version, off, err := parseHandshakeCommon(data, Version, VersionV2)
	if err != nil {
		return nil, err
	}
	hs := &HandshakeV2{
		Handshake: common,
		Version:   version,
		AuthMode:  AuthModeMTLS, // 默认 mTLS
	}

	// v1 握手包到此结束
	if version == Version {
		if off != len(data) {
			return nil, fmt.Errorf("v1: trailing bytes: %d", len(data)-off)
		}
		return hs, nil
	}

	// ── v2 扩展字段 ──

	// AuthMode
	if off >= len(data) {
		return nil, fmt.Errorf("v2: missing auth mode")
	}
	hs.AuthMode = data[off]
	off++
	if hs.AuthMode != AuthModeMTLS && hs.AuthMode != AuthModeDynKey {
		return nil, fmt.Errorf("v2: unsupported auth mode: %d", hs.AuthMode)
	}

	// NonceLen + Nonce
	if off+2 > len(data) {
		return nil, fmt.Errorf("v2: missing nonce length")
	}
	nonceLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if nonceLen != DynKeyNonceLen {
		return nil, fmt.Errorf("v2: invalid nonce length: %d (expected %d)", nonceLen, DynKeyNonceLen)
	}
	if off+nonceLen > len(data) {
		return nil, fmt.Errorf("v2: nonce overflows packet")
	}
	hs.Nonce = make([]byte, nonceLen)
	copy(hs.Nonce, data[off:off+nonceLen])
	off += nonceLen

	// TokenLen + Token
	if off+2 > len(data) {
		return nil, fmt.Errorf("v2: missing token length")
	}
	tokenLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if tokenLen != DynKeyTokenLen {
		return nil, fmt.Errorf("v2: invalid token length: %d (expected %d)", tokenLen, DynKeyTokenLen)
	}
	if off+tokenLen > len(data) {
		return nil, fmt.Errorf("v2: token overflows packet")
	}
	hs.Token = make([]byte, tokenLen)
	copy(hs.Token, data[off:off+tokenLen])
	off += tokenLen
	if off != len(data) {
		return nil, fmt.Errorf("v2: trailing bytes: %d", len(data)-off)
	}

	return hs, nil
}

// parseHandshake 解析握手包 v1（保持向后兼容）
func parseHandshake(data []byte) (*Handshake, error) {
	hs, err := parseHandshakeExtended(data)
	if err != nil {
		return nil, err
	}
	return &hs.Handshake, nil
}
