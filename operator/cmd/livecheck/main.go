// livecheck 通过现有 Kubernetes 身份建立临时端口转发，再运行业务探针。
// 不修改工作负载。默认只提取公共 CA；显式 acceptance 才读取指定 demo 主密钥
// 和初始化口令，并交给子进程内存使用，绝不输出或落盘这些 Secret 内容。
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"time"

	"Threshold/operator/internal/kubeaccess"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
	"strconv"
)

func run() error {
	path := flag.String("kubeconfig", "", "现有 kubeconfig")
	probe := flag.String("probe", "", "本机业务探针可执行文件")
	acceptance := flag.Bool("acceptance", false, "用户授权的 demo 初始化/设备验收；敏感输入只经子进程 stdin")
	podCount := flag.Int("pods", 3, "验收现有 Pod 数（3 或 5），不改变副本数")
	flag.Parse()
	if *podCount != 3 && *podCount != 5 {
		return fmt.Errorf("支持验收 3 或 5 个 Pod")
	}
	if *path == "" || *probe == "" {
		return fmt.Errorf("需要 kubeconfig 和 probe")
	}
	cfg, err := kubeaccess.Load(*path)
	if err != nil {
		return fmt.Errorf("加载身份失败")
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	cfg.Timeout = 10 * time.Second
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("API 客户端初始化失败")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	secret, err := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}).Namespace("threshold-system").Get(ctx, "threshold-tls", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("读取业务 CA 失败；未输出 Secret")
	}
	data, ok := secret.Object["data"].(map[string]any)
	if !ok {
		return fmt.Errorf("缺少公共 CA")
	}
	encoded, ok := data["ca.crt"].(string)
	if !ok {
		return fmt.Errorf("缺少公共 CA")
	}
	ca, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("公共 CA 编码错误")
	}
	secret = nil
	data = nil
	var master string
	var passcodes [3]string
	if *acceptance {
		// 只读取这一个 demo 凭据对象；不列举其他 Secret，不保存主密钥。
		credential, e := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}).Namespace("threshold-system").Get(ctx, "threshold-credentials", metav1.GetOptions{})
		if e != nil {
			return fmt.Errorf("读取 demo 动态认证凭据失败")
		}
		values, _ := credential.Object["data"].(map[string]any)
		value, _ := values["THRESHOLD_MASTER_SECRET"].(string)
		decoded, e := base64.StdEncoding.DecodeString(value)
		if e != nil || len(decoded) == 0 {
			return fmt.Errorf("demo 主密钥缺失")
		}
		master = string(decoded)
		hc, e := rest.HTTPClientFor(cfg)
		if e != nil {
			return fmt.Errorf("日志客户端初始化失败")
		}
		defer hc.CloseIdleConnections()
		pattern := regexp.MustCompile(`One-time passcode: ([0-9a-f]+)`)
		for i := 0; i < 3; i++ {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, fmt.Sprintf("%s/api/v1/namespaces/threshold-system/pods/threshold-%d/log?limitBytes=1048576", cfg.Host, i), nil)
			resp, e := hc.Do(req)
			if e != nil {
				return fmt.Errorf("读取 demo 初始化信息失败")
			}
			body, e := io.ReadAll(io.LimitReader(resp.Body, 1048576))
			resp.Body.Close()
			if e != nil || resp.StatusCode != 200 {
				return fmt.Errorf("读取 demo 初始化信息失败")
			}
			matches := pattern.FindAllSubmatch(body, -1)
			if len(matches) > 0 {
				passcodes[i] = string(matches[len(matches)-1][1])
			}
		}
	}
	// 端口转发直接绑定每个 Pod，不经过随机负载均衡，保证逐节点验证。
	cfg.Timeout = 0
	transport, upgrader, err := spdy.RoundTripperFor(cfg)
	if err != nil {
		return fmt.Errorf("建立转发传输失败")
	}
	var addresses [][2]string
	for i := 0; i < *podCount; i++ {
		endpoint, err := url.Parse(fmt.Sprintf("%s/api/v1/namespaces/threshold-system/pods/threshold-%d/portforward", cfg.Host, i))
		if err != nil {
			return err
		}
		stop, ready := make(chan struct{}), make(chan struct{})
		defer close(stop)
		dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, endpoint)
		forward, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, []string{"0:50051", "0:8443"}, stop, ready, io.Discard, io.Discard)
		if err != nil {
			return fmt.Errorf("转发初始化失败")
		}
		done := make(chan error, 1)
		go func() { done <- forward.ForwardPorts() }()
		select {
		case <-ready:
		case <-time.After(20 * time.Second):
			return fmt.Errorf("threshold-%d 端口转发超时", i)
		case <-done:
			return fmt.Errorf("threshold-%d 端口转发失败", i)
		}
		ports, err := forward.GetPorts()
		if err != nil || len(ports) != 2 {
			return fmt.Errorf("端口获取失败")
		}
		var pair [2]string
		for _, p := range ports {
			if p.Remote == 50051 {
				pair[0] = fmt.Sprintf("127.0.0.1:%d", p.Local)
			} else {
				pair[1] = fmt.Sprintf("127.0.0.1:%d", p.Local)
			}
		}
		// SPDY port-forward 在目标主动 RST 时可能关闭整个会话（包含同 Pod 的
		// gRPC 端口）。拒绝认证就是会主动关闭的场景，不能把它误判成网关
		// 丢失。重建仅恢复本机测试通道，固定本地端口；不重发业务请求。
		// 子进程的 RPC 使用 WaitForReady，TCP 仅在发送握手/业务前重试连接。
		specs := []string{}
		for _, p := range ports {
			specs = append(specs, fmt.Sprintf("%d:%d", p.Local, p.Remote))
		}
		go func(ordinal int, specs []string, done chan error) {
			for {
				select {
				case <-stop:
					return
				case <-done:
				}
				select {
				case <-stop:
					return
				default:
				}
				for {
					newReady := make(chan struct{})
					fresh, e := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, specs, stop, newReady, io.Discard, io.Discard)
					if e != nil {
						return
					}
					newDone := make(chan error, 1)
					go func() { newDone <- fresh.ForwardPorts() }()
					select {
					case <-stop:
						return
					case <-newReady:
						done = newDone
						fmt.Printf("INFO threshold-%d test port-forward re-established after transport closure\n", ordinal)
					case <-newDone:
						select {
						case <-stop:
							return
						case <-time.After(100 * time.Millisecond):
						}
						continue
					}
					break
				}
			}
		}(i, specs, done)
		addresses = append(addresses, pair)
	}
	// Pod 序号不是 Raft 身份。缩容后再扩容的身份从 CR checkpoint 读取，
	// 避免把复用的 threshold-3 PVC 对应的新成员误判成旧 ID 4。
	cr, err := client.Resource(schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}).Namespace("threshold-system").Get(context.Background(), "threshold", metav1.GetOptions{})
	if err != nil {
		return err
	}
	ids, _, _ := unstructured.NestedStringSlice(cr.Object, "status", "membership", "ids")
	var memberIDs []uint64
	if len(ids) >= *podCount {
		for _, id := range ids[:*podCount] {
			parsed, e := strconv.ParseUint(id, 10, 64)
			if e != nil {
				return fmt.Errorf("成员身份无效")
			}
			memberIDs = append(memberIDs, parsed)
		}
	}
	input, _ := json.Marshal(struct {
		CA        string
		Addresses [][2]string
		Master    string
		Passcodes [3]string
		MemberIDs []uint64
	}{string(ca), addresses, master, passcodes, memberIDs})
	testctx, testcancel := context.WithTimeout(context.Background(), 360*time.Second)
	defer testcancel()
	cmd := exec.CommandContext(testctx, *probe)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
