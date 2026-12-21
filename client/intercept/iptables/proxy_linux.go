package iptables

import (
	"Threshold/client/transparent"
	"fmt"
	"net"
	"net/netip"
)

// Proxy 只接管一个预先允许的目标。一个实例可以服务多条连接，帧缓冲不共享。
type Proxy struct {
	Target netip.AddrPort
	Client transparent.Client
}

// Handle 接管 Accept 得到的本地连接，包括关闭责任。不安装规则，也不直连目标。
func (p Proxy) Handle(app *net.TCPConn) (err error) {
	defer func() {
		// 本地 TCP 可能早已建连。握手或转发失败时用 RST 表达异常，而不是正常 EOF。
		if err != nil {
			_ = app.SetLinger(0)
		}
		app.Close()
	}()
	dst, err := OriginalDst(app)
	if err != nil {
		return err
	}
	local := app.LocalAddr().(*net.TCPAddr).AddrPort()
	if dst != p.Target || dst == local || !dst.Addr().Is4() {
		return fmt.Errorf("拒绝非预期目标或回环: %s", dst)
	}
	return p.Client.Forward(app, dst)
}
