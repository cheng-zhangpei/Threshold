package iptables

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

func Load(path string) (Scope, error) {
	var s Scope
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if err = d.Decode(&s); err != nil {
		return s, err
	}
	if d.Decode(new(any)) != io.EOF {
		return s, fmt.Errorf("只允许一份 YAML 文档")
	}
	_, err = s.args("-C", true)
	return s, err
}

// Manage 是一次性的协调操作。独立于代理进程，代理退出不会偷偷移除规则。
func (s Scope) Manage(action string) (string, error) {
	check, err := s.args("-C", true)
	if err != nil {
		return "", err
	}
	if action != "status" && action != "apply" && action != "remove" {
		return "", fmt.Errorf("未知操作 %q", action)
	}
	// -w 只锁一次 iptables 命令。额外的进程锁保护本工具的“检查再执行”。
	lock, err := os.OpenFile("/run/threshold-redirect.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	run := func(args ...string) ([]byte, error) {
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "iptables", append([]string{"-w", "2"}, args...)...)
		cmd.Stderr = &stderr
		out, e := cmd.Output()
		if e != nil {
			return nil, fmt.Errorf("iptables: %w: %s", e, stderr.String())
		}
		return out, nil
	}
	// 查询失败绝不能当作“规则不存在”。先看链是否完整，再让内核核对具体参数。
	inspect := func() (string, error) {
		out, e := run("-t", "nat", "-S")
		if e != nil {
			return "", e
		}
		table := string(out)
		markers := strings.Count(table, marker)
		// 按完整链名统计，避免把 THRESHOLD_OUT_TEST 等其他链算作引用。
		refs := 0
		for _, line := range strings.Split(table, "\n") {
			fields := strings.Fields(line)
			for i, token := range fields {
				if i > 0 && token == chain {
					switch fields[i-1] {
					case "-N", "-A", "-j", "-g":
						refs++
					}
				}
			}
		}
		entries := strings.Count(table, entry)
		if refs == 0 && entries == 0 {
			if markers == 0 {
				return "absent", nil
			}
			if markers == 1 {
				if _, e = run(check...); e == nil {
					return "legacy", nil
				}
			}
			return "", fmt.Errorf("旧规则冲突，请核对原配置")
		}
		// 链名只应出现在声明、入口和唯一的链内规则中。额外引用也不接管。
		if refs != 3 || entries != 1 || markers != 1 || !strings.Contains(table, "-N "+chain+"\n") {
			return "", fmt.Errorf("%s 存在额外引用、规则缺失或同名冲突，拒绝修改", chain)
		}
		jump, redirect, _ := s.layout()
		for _, rule := range [][]string{jump, redirect} {
			if _, e = run(append([]string{"-t", "nat", "-C"}, rule...)...); e != nil {
				return "", fmt.Errorf("规则与配置不匹配: %w", e)
			}
		}
		return "present", nil
	}
	state, err := inspect()
	if err != nil || action == "status" {
		return state, err
	}
	if action == "apply" && state == "present" || action == "remove" && state == "absent" {
		return state, nil
	}
	add, del, _ := s.Preview()
	script, want, result := add, "present", "installed"
	if action == "remove" {
		script, want, result = del, "absent", "removed"
	}
	if state == "legacy" {
		// 不在迁移时擅自改变旧规则相对于其他 OUTPUT 规则的优先级。
		if action == "apply" {
			return "", fmt.Errorf("已有旧版直挂规则，请暂停测试应用后用原配置 remove，再 apply")
		}
		script = "*nat\n-D " + strings.Join(check[3:], " ") + "\nCOMMIT\n"
	}
	// 单个 nat 事务发布入口与子链；--noflush 保留系统已有规则。
	cmd := exec.CommandContext(ctx, "iptables-restore", "-w", "2", "--noflush")
	cmd.Stdin = strings.NewReader(script)
	if out, e := cmd.CombinedOutput(); e != nil {
		return "", fmt.Errorf("iptables-restore: %w: %s", e, out)
	}
	after, err := inspect()
	if err != nil {
		return "", err
	}
	if after != want {
		return "", fmt.Errorf("写后复查失败，请核对 OUTPUT 和 %s", chain)
	}
	return result, nil
}
