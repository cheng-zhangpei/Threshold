// Package transparent 对接 Threshold 网关，不读取 NAT 状态，也不管理系统规则。
package transparent

import (
	"Threshold/client/gateway"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

type Client struct {
	Gateways  gateway.Manager
	Admission *gateway.Admission
	UUID      string
	TLS       *tls.Config
}

// Forward 对已确认目标的 TCP 连接执行 Threshold 握手与双向转发。应用连接由调用方关闭。
func (p Client) Forward(app *net.TCPConn, dst netip.AddrPort) error {
	if !dst.Addr().Is4() || dst.Port() == 0 {
		return fmt.Errorf("无效目标 %s", dst)
	}
	if p.TLS == nil || p.TLS.InsecureSkipVerify || len(p.TLS.Certificates) == 0 || len(p.UUID) == 0 || len(p.UUID) > 64 {
		return fmt.Errorf("需要 mTLS 和有效的设备 UUID")
	}
	// 只有本地代理知道网关选址。原始目的地址仍随 v3 握手发给选中的网关。
	local := app.LocalAddr().(*net.TCPAddr).AddrPort()
	until := time.Now().Add(10 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), until)
	var endpoint netip.AddrPort
	var reservation *gateway.Reservation
	var err error
	if p.Admission != nil {
		endpoint, reservation, err = p.Admission.Acquire(ctx, p.Gateways, local, dst)
	} else {
		endpoint, err = p.Gateways.Resolve(ctx, local, dst)
	}
	cancel()
	if err != nil {
		return err
	}
	if reservation != nil {
		defer reservation.Release()
	}
	// 选址、排队、拨号、TLS、Threshold 协商共享同一段建连预算。
	gw, err := tls.DialWithDialer(&net.Dialer{Deadline: until}, "tcp4", endpoint.String(), p.TLS)
	if err != nil {
		return fmt.Errorf("网关 TLS: %w", err)
	}
	defer gw.Close()
	if err = gw.SetDeadline(until); err != nil {
		return err
	}
	size, err := negotiate(gw, p.UUID, dst)
	if err != nil {
		return fmt.Errorf("v3 握手: %w", err)
	}
	if err = gw.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if reservation != nil {
		reservation.Established()
	}

	// 两个方向独立。正常半关闭后留时间给反向数据；异常则立即唤醒另一端。
	done := make(chan error, 2)
	go func() { done <- upload(app, gw, size) }()
	go func() { done <- download(gw, app, size) }()
	first := <-done
	deadline := time.Now()
	if first == nil {
		deadline = deadline.Add(30 * time.Second)
	}
	app.SetDeadline(deadline)
	gw.SetDeadline(deadline)
	second := <-done
	if first != nil {
		return first
	}
	return second
}

// v3 请求的外层和后续上行数据一样，都是四字节大端长度 + 正文。
// 这里只实现 IPv4 + mTLS；设备证书在 TLS 阶段交付，认证扩展为空。
func negotiate(gw *tls.Conn, uuid string, dst netip.AddrPort) (int, error) {
	const required = 3 // Stream V1 | HalfClose
	be := binary.BigEndian
	b := []byte{0, 0, 0, 0, 'T', 'H', 3, byte(len(uuid))}
	b = append(b, uuid...)
	b = append(b, 1) // IPv4
	b = be.AppendUint16(b, dst.Port())
	b = append(b, dst.Addr().AsSlice()...)
	b = append(b, 0) // mTLS
	b = be.AppendUint32(b, required)
	b = be.AppendUint32(b, 0) // 不请求额外能力
	b = be.AppendUint16(b, 0)
	be.PutUint32(b, uint32(len(b)-4))
	if _, err := gw.Write(b); err != nil {
		return 0, err
	}
	var h [5]byte
	if _, err := io.ReadFull(gw, h[:]); err != nil {
		return 0, err
	}
	if h[0] != 0 || be.Uint32(h[1:]) != 11 {
		return 0, fmt.Errorf("协商失败 status=%d length=%d", h[0], be.Uint32(h[1:]))
	}
	var reply [11]byte
	if _, err := io.ReadFull(gw, reply[:]); err != nil {
		return 0, err
	}
	n := be.Uint32(reply[7:])
	if string(reply[:3]) != "TH\x01" || be.Uint32(reply[3:]) != required || n == 0 || n > 1<<20 {
		return 0, fmt.Errorf("网关返回无效 Stream V1 参数")
	}
	return int(n), nil
}

// 一次只持有一块数据。网关写不动时不再读应用，靠 TCP 背压限速。
func upload(app *net.TCPConn, gw *tls.Conn, size int) error {
	b := make([]byte, 4+min(size, 32<<10))
	for {
		n, err := app.Read(b[4:])
		if n > 0 {
			binary.BigEndian.PutUint32(b, uint32(n))
			if _, e := gw.Write(b[:4+n]); e != nil {
				return e
			}
		}
		if err == io.EOF {
			_, e := gw.Write([]byte{0, 0, 0, 0}) // 只结束上行，不能关闭整个 TLS
			return e
		}
		if err != nil {
			return err
		}
	}
}

// 下行多一个状态字节。只认显式 StatusEOF，TLS 意外断开不能当正常结束。
func download(gw *tls.Conn, app *net.TCPConn, size int) error {
	var h [5]byte
	b := make([]byte, min(size, 32<<10))
	for {
		if _, err := io.ReadFull(gw, h[:]); err != nil {
			return fmt.Errorf("下行帧头: %w", err)
		}
		n := binary.BigEndian.Uint32(h[1:])
		if h[0] == 5 && n == 0 {
			return app.CloseWrite()
		}
		if h[0] != 0 || n == 0 || n > uint32(size) {
			return fmt.Errorf("异常下行帧 status=%d length=%d", h[0], n)
		}
		for n > 0 {
			part := b[:min(n, uint32(len(b)))]
			if _, err := io.ReadFull(gw, part); err != nil {
				return err
			}
			if _, err := app.Write(part); err != nil {
				return err
			}
			n -= uint32(len(part))
		}
	}
}
