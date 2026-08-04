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

	AddrIPv4 byte = 0x01
	AddrIPv6 byte = 0x02

	StatusOK         byte = 0x00
	StatusBlocked    byte = 0x01
	StatusLimited    byte = 0x02
	StatusError      byte = 0x03 // 网络/上游错误（区别于安全阻断）
	StatusAuthFailed byte = 0x04 // 动态密钥验证失败

	MaxPayloadSize = 1 << 20 // 1MB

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
	case AuthModeDynKey:
		return "dynkey"
	default:
		return "mtls"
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
	_, err := w.Write(buf)
	return err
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
	if len(data) < 7 {
		return nil, fmt.Errorf("handshake too short: %d bytes", len(data))
	}

	// Magic
	if data[0] != Magic0 || data[1] != Magic1 {
		return nil, fmt.Errorf("bad magic: 0x%02x 0x%02x", data[0], data[1])
	}

	version := data[2]
	if version != Version && version != VersionV2 {
		return nil, fmt.Errorf("unsupported version: %d", version)
	}

	// 解析公共字段（v1 和 v2 前半部分相同）
	off := 3

	// UUID
	uuidLen := int(data[off])
	off++
	if off+uuidLen > len(data) {
		return nil, fmt.Errorf("uuid overflows packet")
	}
	uuid := string(data[off : off+uuidLen])
	off += uuidLen

	// 地址族
	if off >= len(data) {
		return nil, fmt.Errorf("missing addr family")
	}
	family := data[off]
	off++

	// 端口
	if off+2 > len(data) {
		return nil, fmt.Errorf("missing port")
	}
	port := binary.BigEndian.Uint16(data[off : off+2])
	off += 2

	// IP
	var ip string
	switch family {
	case AddrIPv4:
		if off+4 > len(data) {
			return nil, fmt.Errorf("ipv4 addr too short")
		}
		ip = net.IP(data[off : off+4]).String()
		off += 4
	case AddrIPv6:
		if off+16 > len(data) {
			return nil, fmt.Errorf("ipv6 addr too short")
		}
		ip = net.IP(data[off : off+16]).String()
		off += 16
	default:
		return nil, fmt.Errorf("unknown addr family: %d", family)
	}

	hs := &HandshakeV2{
		Handshake: Handshake{
			UUID:       uuid,
			AddrFamily: family,
			Port:       port,
			IP:         ip,
			Target:     net.JoinHostPort(ip, fmt.Sprintf("%d", port)),
		},
		Version:  version,
		AuthMode: AuthModeMTLS, // 默认 mTLS
	}

	// v1 握手包到此结束
	if version == Version {
		return hs, nil
	}

	// ── v2 扩展字段 ──

	// AuthMode
	if off >= len(data) {
		return nil, fmt.Errorf("v2: missing auth mode")
	}
	hs.AuthMode = data[off]
	off++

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
