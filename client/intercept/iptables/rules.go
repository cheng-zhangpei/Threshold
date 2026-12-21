// Package iptables 管理 Linux 本机 TCP 重定向规则并恢复原始目的地址。
package iptables

import (
	"fmt"
	"strconv"
	"strings"
)

// Scope 是规则工具和本地代理共享的范围；第一版只允许 IPv4 回环目标。
type Scope struct {
	AppUID     uint32 `yaml:"app_uid"`
	TargetPort uint16 `yaml:"target_port"`
	ProxyPort  uint16 `yaml:"proxy_port"`
}

const marker = "threshold-local-v1"
const chain = "THRESHOLD_OUT"
const entry = "threshold-entry-v1"

// args 用于直接执行 iptables，不把 YAML 拼进 shell。标记只标识本工具管理的规则。
func (s Scope) args(action string, managed bool) ([]string, error) {
	if s.AppUID == 0 || s.AppUID == ^uint32(0) || s.TargetPort == 0 || s.ProxyPort == 0 || s.TargetPort == s.ProxyPort {
		return nil, fmt.Errorf("需要非 root 的应用 UID 和两个不同的非零端口")
	}
	args := []string{"-t", "nat", action, "OUTPUT", "-p", "tcp", "-d", "127.0.0.1/32", "--dport", strconv.Itoa(int(s.TargetPort)), "-m", "owner", "--uid-owner", fmt.Sprint(s.AppUID)}
	if managed {
		args = append(args, "-m", "comment", "--comment", marker)
	}
	return append(args, "-j", "REDIRECT", "--to-ports", strconv.Itoa(int(s.ProxyPort))), nil
}

// layout 保留旧版的完整匹配条件。入口只分流本机 TCP，未命中重定向时
// 内核走到自定义链末尾，自动返回 OUTPUT 的下一条规则。
func (s Scope) layout() (jump, redirect []string, err error) {
	old, err := s.args("-A", true)
	if err != nil {
		return nil, nil, err
	}
	jump = []string{"OUTPUT", "-p", "tcp", "-m", "comment", "--comment", entry, "-j", chain}
	redirect = append([]string{chain}, old[4:]...)
	return jump, redirect, nil
}

// Preview 和执行共用同一份规则。使用 -N 而不是 :链名，避免重置同名链。
// 只按完整规则删除；若有其他规则或引用，-X 会失败，不主动清空链。
func (s Scope) Preview() (string, string, error) {
	jump, redirect, err := s.layout()
	if err != nil {
		return "", "", err
	}
	j, r := strings.Join(jump, " "), strings.Join(redirect, " ")
	add := "*nat\n-N " + chain + "\n-A " + r + "\n-A " + j + "\nCOMMIT\n"
	del := "*nat\n-D " + j + "\n-D " + r + "\n-X " + chain + "\nCOMMIT\n"
	return add, del, nil
}
func (s Scope) preview(managed bool) (string, string, error) {
	a, err := s.args("-A", managed)
	if err != nil {
		return "", "", err
	}
	d, _ := s.args("-D", managed)
	return "iptables " + strings.Join(a, " "), "iptables " + strings.Join(d, " "), nil
}

// Preview 用一个回环地址上的测试服务演示 REDIRECT，不接管整机流量。
// appUID 是测试应用的 Linux 用户 ID；本地代理应使用另一个 UID，避免再次命中规则。
func Preview(appUID uint32, targetPort, proxyPort uint16) (add, remove string, err error) {
	// 保留早期教学示例的输出。新工具使用 Scope.Preview，带管理标记。
	return (Scope{appUID, targetPort, proxyPort}).preview(false)
}
