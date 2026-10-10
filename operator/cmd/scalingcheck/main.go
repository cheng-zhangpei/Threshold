// scalingcheck 先核验真实集群的扩缩容前置条件，不通过时不修改副本或成员。
package main

import (
	"Threshold/operator/internal/kubeaccess"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"net/http"
	"net/url"
	"os"
	"sort"
	"time"
)

func run() error {
	path := flag.String("kubeconfig", "", "现有集群凭据路径")
	roll := flag.Int("roll-ordinal", -1, "显式升级一个现有 Pod（0..2），保留 PVC；不执行成员变更")
	operatorImage := flag.String("upgrade-operator", "", "显式升级单实例 Recreate Operator 的固定 digest")
	contract := flag.Bool("install-scaling-contract", false, "安装本项目 CRD schema 和命名空间 Role；不启用成员变更")
	enable := flag.Bool("enable-membership", false, "核验新版 Server 查询后启用驻留 Operator 的成员协调")
	want := flag.Int("replicas", 0, "通过 CR 声明 3 或 5 并核验实际成员/Pod 收敛；不直接操作 StatefulSet 副本数")
	restartAtFour := flag.Bool("restart-operator-at-four", false, "扩容途经四 Pod 时重启一次 Operator，验证 checkpoint 恢复")
	restartLeader := flag.Bool("restart-leader", false, "重启当前真实 Leader Pod，验证重新选举与原 PVC 恢复")
	flag.Parse()
	cfg, err := kubeaccess.Load(*path)
	if err != nil {
		return err
	}
	cfg.Timeout = 10 * time.Second
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	c, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if *restartLeader {
		testCtx, stop := context.WithTimeout(context.Background(), 4*time.Minute)
		defer stop()
		return restartLeaderPod(testCtx, c, cfg)
	}
	if *enable || *want != 0 {
		testCtx, stop := context.WithTimeout(context.Background(), 12*time.Minute)
		defer stop()
		return verifyScaling(testCtx, c, cfg, *enable, *want, *restartAtFour)
	}
	if *contract {
		return installContract(ctx, c)
	}
	if *operatorImage != "" {
		upgradeCtx, stop := context.WithTimeout(context.Background(), 4*time.Minute)
		defer stop()
		return upgradeOperator(upgradeCtx, c, *operatorImage)
	}
	if *roll >= 0 {
		upgradeCtx, stop := context.WithTimeout(context.Background(), 4*time.Minute)
		defer stop()
		return upgradeOne(upgradeCtx, c, *roll)
	}
	ns := "threshold-system"
	secret, err := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}).Namespace(ns).Get(ctx, "threshold-tls", metav1.GetOptions{})
	if err != nil {
		return err
	}
	data, _, err := unstructured.NestedStringMap(secret.Object, "data")
	if err != nil {
		return err
	}
	// 只输出键名和公开证书的 SAN/有效期，不输出 Secret 值或私钥。
	keys := []string{}
	certs := map[string]any{}
	for key, value := range data {
		keys = append(keys, key)
		if len(key) < 4 || key[len(key)-4:] != ".crt" {
			continue
		}
		raw, e := base64.StdEncoding.DecodeString(value)
		if e != nil {
			return fmt.Errorf("certificate %s decode failed", key)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return fmt.Errorf("certificate %s invalid PEM", key)
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return fmt.Errorf("certificate %s parse failed", key)
		}
		certs[key] = map[string]any{"dns": cert.DNSNames, "notAfter": cert.NotAfter}
	}
	sort.Strings(keys)
	missing := []string{}
	for ordinal := 0; ordinal < 5; ordinal++ {
		for _, suffix := range []string{"server.crt", "server.key", "peer.crt", "peer.key"} {
			key := fmt.Sprintf("threshold-%d.%s", ordinal, suffix)
			if _, ok := data[key]; !ok {
				missing = append(missing, key)
			}
		}
	}
	report := map[string]any{"tlsKeys": keys, "publicCertificates": certs, "missingForFive": missing, "mutations": 0}
	b, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(b))
	if len(missing) > 0 {
		return fmt.Errorf("five-node certificate preflight blocked: %d missing keys; no ConfChange submitted", len(missing))
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
