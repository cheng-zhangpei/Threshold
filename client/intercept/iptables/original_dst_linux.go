package iptables

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// OriginalDst 从 Accept 返回的 IPv4 TCP 连接读取 NAT 之前的目标。
// 查询成功本身不证明发生过重定向：直连时也可能返回当前监听地址。
func OriginalDst(conn *net.TCPConn) (netip.AddrPort, error) {
	// 1. 借用已连接的 socket，不是监听 socket。不要复制或手动关闭这个 fd。
	raw, err := conn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}

	// 2. 内核把结果写进 sockaddr_in，并通过 size 告诉我们实际写了多少字节。
	// fd 只在 Control 回调内有效；Control 的错误和系统调用的错误要分开检查。
	var addr unix.RawSockaddrInet4
	size := uint32(unix.SizeofSockaddrInet4)
	var errno unix.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_IP, unix.SO_ORIGINAL_DST,
			uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)), 0)
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	if errno != 0 {
		return netip.AddrPort{}, fmt.Errorf("SO_ORIGINAL_DST: %w", errno)
	}
	if size != unix.SizeofSockaddrInet4 || addr.Family != unix.AF_INET {
		return netip.AddrPort{}, fmt.Errorf("unexpected original destination: family=%d size=%d", addr.Family, size)
	}

	// 3. IP 已经是四个地址字节；端口按网络字节序（大端）解读。
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&addr.Port))[:])
	return netip.AddrPortFrom(netip.AddrFrom4(addr.Addr), port), nil
}
