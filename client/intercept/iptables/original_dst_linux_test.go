package iptables

import (
	"net"
	"os"
	"testing"
	"time"
)

// 仅在预先配置好 REDIRECT 的隔离网络中运行。测试自身不修改规则。
func TestRedirectOriginalDst(t *testing.T) {
	if os.Getenv("THRESHOLD_REDIRECT_LAB") != "1" {
		t.Skip("需要隔离网络内的 18080 -> 15001 规则")
	}
	// 本机只在代理端口监听，没有服务监听原始目标端口。
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 15001})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTimeout("tcp4", "127.0.0.1:18080", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ln.SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst, err := OriginalDst(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("代理收到连接：%s，原始目标：%s", conn.LocalAddr(), dst)
	if conn.LocalAddr().String() != "127.0.0.1:15001" || dst.String() != "127.0.0.1:18080" {
		t.Fatal("重定向地址或原始目标不符合预期")
	}
}
