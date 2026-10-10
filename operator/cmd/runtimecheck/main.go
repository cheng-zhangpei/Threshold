// runtimecheck 是显式执行的本地 demo 验收器，不打包进 Operator 镜像。
// 它运行真正的 informer/controller/runtimepolicy，临时修改 demo 的 App 目标范围，
// 分别观察三节点的访问结果，结束后恢复 App、CR 并撤销测试设备。
package main

import (
	"Threshold/operator/internal/controller"
	"Threshold/operator/internal/kubeaccess"
	"Threshold/operator/internal/runtimepolicy"
	"Threshold/pkg/dynkey"
	pb "Threshold/pkg/proto/pb"
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sigs.k8s.io/yaml"
	"slices"
	"strings"
	"time"
)

func stream(addr string, conf *tls.Config, signer *dynkey.Manager, uuid string, want bool) error {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: conf.Clone()}
	c, e := d.DialContext(context.Background(), "tcp", addr)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	nonce := make([]byte, 32)
	rand.Read(nonce)
	mac := hmac.New(sha256.New, signer.DeriveKey(uuid, signer.CurrentBucket()))
	mac.Write(nonce)
	packet := append([]byte{0x54, 0x48, 3, byte(len(uuid))}, uuid...)
	packet = append(packet, 1, 0x1f, 0x90, 10, 105, 117, 247, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 68)
	auth := make([]byte, 68)
	binary.BigEndian.PutUint16(auth, 32)
	copy(auth[2:], nonce)
	binary.BigEndian.PutUint16(auth[34:], 32)
	copy(auth[36:], mac.Sum(nil))
	packet = append(packet, auth...)
	send := func(p []byte) error {
		frame := make([]byte, len(p)+4)
		binary.BigEndian.PutUint32(frame, uint32(len(p)))
		copy(frame[4:], p)
		_, e := io.Copy(c, bytes.NewReader(frame))
		return e
	}
	read := func() (byte, []byte, error) {
		h := make([]byte, 5)
		if _, e := io.ReadFull(c, h); e != nil {
			return 0, nil, e
		}
		n := binary.BigEndian.Uint32(h[1:])
		if n > 1<<20 {
			return 0, nil, fmt.Errorf("oversized frame")
		}
		p := make([]byte, n)
		_, e := io.ReadFull(c, p)
		return h[0], p, e
	}
	if e = send(packet); e != nil {
		return e
	}
	status, p, e := read()
	if e != nil {
		return e
	}
	if !want {
		if status != 1 {
			return fmt.Errorf("expected route denial StatusBlocked, got %d", status)
		}
		return nil
	}
	if status != 0 || len(p) != 11 {
		return fmt.Errorf("expected v3 negotiation success, got %d", status)
	}
	if e = send([]byte("GET / HTTP/1.1\r\nHost: demo.internal\r\nConnection: close\r\n\r\n")); e != nil {
		return e
	}
	var raw []byte
	for len(raw) < 1<<20 {
		status, p, e = read()
		if e != nil {
			return e
		}
		if status == 5 {
			break
		}
		if status != 0 {
			return fmt.Errorf("stream status=%d", status)
		}
		raw = append(raw, p...)
	}
	response, e := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if e != nil {
		return e
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, 4096))
	if e != nil || response.StatusCode != 200 || strings.TrimSpace(string(body)) != "threshold-demo-backend-ok" {
		return fmt.Errorf("backend response mismatch")
	}
	return nil
}
func run() (result error) {
	var input struct {
		CA, Master string
		Addresses  [][2]string
	}
	if e := json.NewDecoder(io.LimitReader(os.Stdin, 65536)).Decode(&input); e != nil {
		return e
	}
	if (len(input.Addresses) != 3 && len(input.Addresses) != 5) || input.Master == "" {
		return fmt.Errorf("missing demo inputs")
	}
	cfg, e := kubeaccess.Load("../.local/k8s/minikube-vm/kubeconfig.yaml")
	if e != nil {
		return fmt.Errorf("Kubernetes identity unavailable")
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	client, e := dynamic.NewForConfig(cfg)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 320*time.Second)
	defer cancel()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(input.CA))
	conf := &tls.Config{RootCAs: roots, ServerName: "threshold-client.threshold-system.svc.cluster.local", MinVersion: tls.VersionTLS12}
	var clients []pb.SecurityProxyClient
	leader := -1
	for i, pair := range input.Addresses {
		c, e := grpc.NewClient(pair[0], grpc.WithTransportCredentials(credentials.NewTLS(conf.Clone())))
		if e != nil {
			return e
		}
		defer c.Close()
		clients = append(clients, pb.NewSecurityProxyClient(c))
		s, e := pb.NewClusterControlClient(c).GetStatus(ctx, &pb.ClusterStatusRequest{})
		if e != nil {
			return e
		}
		if s.Id == s.Leader {
			leader = i
		}
	}
	if leader < 0 {
		return fmt.Errorf("leader not found")
	}
	raw, e := os.ReadFile("../.local/k8s/demo-admin.json")
	if e != nil {
		return fmt.Errorf("demo administrator file missing")
	}
	var identity struct{ Username, Password string }
	if e = json.Unmarshal(raw, &identity); e != nil {
		return e
	}
	login, e := clients[leader].LoginAdmin(ctx, &pb.LoginAdminRequest{Username: identity.Username, Password: identity.Password, TtlSeconds: 600})
	if e != nil || !login.Success {
		return fmt.Errorf("demo admin login failed")
	}
	token := login.Token
	// 显式指定已推送 digest 时，测试集群驻留 Operator，不启动本地第二个策略控制器。
	// 新 Token 仅经 TLS、API 和 Secret 内存对象传递，不打印或写入测试日志。
	deployedImage := os.Getenv("THRESHOLD_OPERATOR_TEST_IMAGE")
	if deployedImage != "" && deployedImage != "existing" {
		admin, e := clients[leader].LoginAdmin(ctx, &pb.LoginAdminRequest{Username: identity.Username, Password: identity.Password, TtlSeconds: 86400})
		if e != nil || !admin.Success {
			return fmt.Errorf("operator administrator login failed")
		}
		if e = deployOperator(ctx, client, cfg, deployedImage, input.CA, admin.Token); e != nil {
			return e
		}
		fmt.Println("PASS deployed Operator rollout: verified image, single instance, cache synced; membership disabled")
	}
	original, e := clients[leader].GetApp(ctx, &pb.GetAppRequest{Token: token, Id: "demo"})
	if e != nil || !original.Found {
		return fmt.Errorf("demo App missing")
	}
	if !slices.Contains(original.App.Backends, "10.105.117.247:8080") || original.App.Subnet != "" {
		return fmt.Errorf("demo baseline differs; refuse unsafe test")
	}
	// CRD 只新增 runtime 字段 schema，保留现有其他字段和版本；不删除 CRD/资源。
	crdResource := client.Resource(schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"})
	crd, e := crdResource.Get(ctx, "thresholdclusters.threshold.io", metav1.GetOptions{})
	if e != nil {
		return e
	}
	schemaRaw, e := os.ReadFile("config/crd/threshold.io_thresholdclusters.yaml")
	if e != nil {
		return e
	}
	var wanted map[string]any
	if e = yaml.Unmarshal(schemaRaw, &wanted); e != nil {
		return e
	}
	versions := wanted["spec"].(map[string]any)["versions"].([]any)
	property := versions[0].(map[string]any)["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)["properties"].(map[string]any)["spec"].(map[string]any)["properties"].(map[string]any)["runtime"]
	patch, _ := json.Marshal([]map[string]any{{"op": "test", "path": "/metadata/resourceVersion", "value": crd.GetResourceVersion()}, {"op": "add", "path": "/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/runtime", "value": property}})
	if _, e = crdResource.Patch(ctx, crd.GetName(), types.JSONPatchType, patch, metav1.PatchOptions{}); e != nil {
		return fmt.Errorf("runtime schema admission: %v", e)
	}
	resource := client.Resource(controller.Resource).Namespace("threshold-system")
	parent, e := resource.Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	oldRuntime, hadRuntime, e := unstructured.NestedMap(parent.Object, "spec", "runtime")
	if e != nil {
		return e
	}
	if hadRuntime {
		return fmt.Errorf("existing runtime declaration; refuse to overwrite")
	}
	root, e := os.MkdirTemp("", "threshold-runtime-check-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	dir := filepath.Join(root, "threshold-system", "threshold")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, "ca.crt"), []byte(input.CA), 0600); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, "token"), []byte(token), 0600); e != nil {
		return e
	}
	policy := &runtimepolicy.Reconciler{Client: client, Connector: &runtimepolicy.GRPCConnector{Root: root, Address: func(_ *unstructured.Unstructured, i int) string { return input.Addresses[i][0] }}}
	ctrl, e := controller.NewWithRuntime(client, "threshold-system", log.New(io.Discard, "", 0), nil, policy)
	if e != nil {
		return e
	}
	runctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	if deployedImage == "" {
		go func() { done <- ctrl.Run(runctx) }()
	} else {
		close(done)
	}
	stopped := false
	// 清理前先停控制循环，防止恢复原 App 时又被尚未恢复的 CR 反向覆盖。
	stopController := func() {
		if !stopped {
			stop()
			<-done
			stopped = true
		}
	}
	defer stopController()
	uuid := fmt.Sprintf("operator-runtime-%d", time.Now().Unix())
	registered, e := clients[leader].RegisterDevice(ctx, &pb.RegisterDeviceRequest{Token: token, DeviceUuid: uuid, OsType: "linux", Ip: "127.0.0.1"})
	if e != nil || !registered.Success {
		return fmt.Errorf("test device registration failed")
	}
	defer func() {
		x, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r, e := clients[leader].UnregisterDevice(x, &pb.UnregisterDeviceRequest{Token: token, DeviceUuid: uuid, OsType: "linux", Ip: "127.0.0.1"})
		if e != nil || !r.Success {
			result = fmt.Errorf("test device cleanup failed: %s", uuid)
		}
	}()
	auth, e := clients[leader].SetDeviceAuthMode(ctx, &pb.SetDeviceAuthModeRequest{Token: token, DeviceUuid: uuid, AuthMode: "dynamic_key"})
	if e != nil || !auth.Success {
		return fmt.Errorf("test auth setup failed")
	}
	signer := dynkey.NewManagerWithSecret(input.Master, 60, 1)
	defer signer.Stop()
	appMap := func(backends []string) map[string]any {
		toAny := func(values []string) []any {
			out := []any{}
			for _, s := range values {
				out = append(out, s)
			}
			return out
		}
		a := original.App
		return map[string]any{"id": a.Id, "state": "present", "domains": toAny(a.Domains), "paths": toAny(a.Paths), "backends": toAny(backends), "subnet": a.Subnet, "lbPolicy": a.LbPolicy}
	}
	declare := func(backends []string) error {
		current, e := resource.Get(ctx, "threshold", metav1.GetOptions{})
		if e != nil {
			return e
		}
		if current.GetUID() != parent.GetUID() {
			return fmt.Errorf("CR replaced")
		}
		unstructured.SetNestedMap(current.Object, map[string]any{"apps": []any{appMap(backends)}}, "spec", "runtime")
		_, e = resource.Update(ctx, current, metav1.UpdateOptions{})
		return e
	}
	wait := func(backends []string) error {
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			all := true
			for _, c := range clients {
				a, e := c.GetApp(ctx, &pb.GetAppRequest{Token: token, Id: "demo"})
				if e != nil || !a.Found || !slices.Equal(a.App.Backends, backends) {
					all = false
					break
				}
			}
			if all {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return fmt.Errorf("App did not converge through informer/reconcile")
	}
	restore := func() error {
		if deployedImage != "" { // 先让驻留控制器收敛回原声明，再停止托管，避免与恢复 RPC 竞争。
			if e := declare(original.App.Backends); e != nil {
				return e
			}
			if e := wait(original.App.Backends); e != nil {
				return e
			}
		}
		x, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		r, e := clients[leader].GetApp(x, &pb.GetAppRequest{Token: token, Id: "demo"})
		if e != nil {
			return e
		}
		if !slices.Equal(r.App.Backends, original.App.Backends) {
			r, e2 := clients[leader].UpsertApp(x, &pb.UpsertAppRequest{Token: token, ExpectedVersion: r.Version, App: original.App})
			if e2 != nil || !r.Success {
				return fmt.Errorf("App emergency restoration failed")
			}
		}
		current, e := resource.Get(x, "threshold", metav1.GetOptions{})
		if e != nil {
			return e
		}
		if current.GetUID() != parent.GetUID() {
			return fmt.Errorf("refuse cleanup of replaced CR")
		}
		if hadRuntime {
			unstructured.SetNestedMap(current.Object, oldRuntime, "spec", "runtime")
		} else {
			unstructured.RemoveNestedField(current.Object, "spec", "runtime")
		}
		_, e = resource.Update(x, current, metav1.UpdateOptions{})
		return e
	}
	dirty := false
	defer func() {
		if dirty {
			stopController()
			if e := restore(); e != nil {
				result = e
			}
		}
	}()
	for i, pair := range input.Addresses {
		if e = stream(pair[1], conf, signer, uuid, true); e != nil {
			return fmt.Errorf("baseline threshold-%d: %v", i, e)
		}
	}
	fmt.Printf("PASS baseline: %d real nodes return backend response\n", len(clients))
	narrow := []string{}
	for _, b := range original.App.Backends {
		if b != "10.105.117.247:8080" {
			narrow = append(narrow, b)
		}
	}
	if len(narrow) == 0 {
		return fmt.Errorf("no DNS backend left for bounded test")
	}
	dirty = true
	if e = declare(narrow); e != nil {
		return e
	}
	if e = wait(narrow); e != nil {
		return e
	}
	for i, pair := range input.Addresses {
		if e = stream(pair[1], conf, signer, uuid, false); e != nil {
			return fmt.Errorf("dynamic deny threshold-%d: %v", i, e)
		}
	}
	fmt.Printf("PASS real CR update -> informer -> runtimepolicy -> Leader CAS -> Raft: all %d nodes deny removed target\n", len(clients))
	if e = declare(original.App.Backends); e != nil {
		return e
	}
	if e = wait(original.App.Backends); e != nil {
		return e
	}
	for i, pair := range input.Addresses {
		if e = stream(pair[1], conf, signer, uuid, true); e != nil {
			return fmt.Errorf("dynamic restore threshold-%d: %v", i, e)
		}
	}
	fmt.Printf("PASS second CR update: all %d nodes allow restored target without Pod restart\n", len(clients))
	stopController()
	if e = restore(); e != nil {
		return e
	}
	dirty = false
	if deployedImage == "" {
		fmt.Println("PASS dynamic configuration restored; demo deployment/PVC/image untouched")
	} else {
		fmt.Println("PASS dynamic configuration restored; Server Pods/PVC unchanged; upgraded Operator remains enabled")
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
