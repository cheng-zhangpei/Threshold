package main

import (
	pb "Threshold/pkg/proto/pb"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// membershipView 只通过现有 API 建临时 Pod 转发，再验证真实 gRPC TLS。
// Token 只在进程内读取/发送，不保存、不打印。每轮重新发现 Leader，不能
// 把某一个 Pod 或 Service 随机选中的 follower 当成管理接口的执行节点。
func membershipView(ctx context.Context, c dynamic.Interface, cfg *rest.Config, count int) (*pb.ClusterMembershipResponse, error) {
	secret, e := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}).Namespace("threshold-system").Get(ctx, "threshold-operator-control", metav1.GetOptions{})
	if e != nil {
		return nil, e
	}
	values, _, _ := unstructured.NestedStringMap(secret.Object, "data")
	ca, e := base64.StdEncoding.DecodeString(values["ca.crt"])
	if e != nil {
		return nil, fmt.Errorf("CA encoding invalid")
	}
	token, e := base64.StdEncoding.DecodeString(values["token"])
	if e != nil || len(token) == 0 {
		return nil, fmt.Errorf("control token missing")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("CA invalid")
	}
	forwarding := rest.CopyConfig(cfg)
	forwarding.Timeout = 0
	transport, upgrader, e := spdy.RoundTripperFor(forwarding)
	if e != nil {
		return nil, e
	}
	var lastErr error
	for ordinal := 0; ordinal < count; ordinal++ {
		view, e := func() (*pb.ClusterMembershipResponse, error) {
			endpoint, _ := url.Parse(fmt.Sprintf("%s/api/v1/namespaces/threshold-system/pods/threshold-%d/portforward", cfg.Host, ordinal))
			stop, ready := make(chan struct{}), make(chan struct{})
			defer close(stop)
			dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, endpoint)
			forward, e := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, []string{"0:50051"}, stop, ready, io.Discard, io.Discard)
			if e != nil {
				return nil, e
			}
			done := make(chan error, 1)
			go func() { done <- forward.ForwardPorts() }()
			select {
			case <-ready:
			case <-done:
				return nil, fmt.Errorf("Pod forwarding unavailable")
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
				return nil, fmt.Errorf("Pod forwarding timeout")
			}
			ports, e := forward.GetPorts()
			if e != nil || len(ports) != 1 {
				return nil, fmt.Errorf("forwarded port unavailable")
			}
			conn, e := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", ports[0].Local), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "threshold-client.threshold-system.svc.cluster.local", MinVersion: tls.VersionTLS12})))
			if e != nil {
				return nil, e
			}
			defer conn.Close()
			request, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			control := pb.NewClusterControlClient(conn)
			status, e := control.GetStatus(request, &pb.ClusterStatusRequest{})
			if e != nil {
				return nil, e
			}
			if status.Id != status.Leader || status.Leader == 0 {
				return nil, nil
			}
			return control.GetMembership(request, &pb.ClusterMembershipRequest{Token: string(token)})
		}()
		if e != nil {
			lastErr = fmt.Errorf("threshold-%d membership discovery: %w", ordinal, e)
			continue
		}
		if view != nil {
			return view, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no Leader found")
}

func verifyScaling(ctx context.Context, c dynamic.Interface, cfg *rest.Config, enable bool, want int, restartAtFour bool) error {
	if want != 0 && want != 3 && want != 5 {
		return fmt.Errorf("acceptance target must be 3 or 5")
	}
	ns := "threshold-system"
	pvcClient := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(ns)
	retained := map[string]types.UID{}
	for ordinal := 0; ordinal < 5; ordinal++ {
		name := fmt.Sprintf("data-threshold-%d", ordinal)
		p, e := pvcClient.Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(e) {
			continue
		}
		if e != nil {
			return e
		}
		retained[name] = p.GetUID()
	}
	crs := c.Resource(schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}).Namespace(ns)
	stsClient := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}).Namespace(ns)
	cr, e := crs.Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	sts, e := stsClient.Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	count, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
	// 首次启用/每次声明前都验证真实的已认证成员接口，缺少支持/过期 Token
	// 必须停止，不能先修改目标副本数让工作队列持续失败。
	view, e := membershipView(ctx, c, cfg, int(count))
	if e != nil {
		return e
	}
	fmt.Printf("PASS authenticated Leader membership: leader=%d members=%d retired=%v\n", view.Leader, len(view.Members), view.RetiredIds)
	deps := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace(ns)
	dep, e := deps.Get(ctx, "threshold-operator", metav1.GetOptions{})
	if e != nil {
		return e
	}
	containers, _, _ := unstructured.NestedSlice(dep.Object, "spec", "template", "spec", "containers")
	if len(containers) != 1 {
		return fmt.Errorf("unexpected Operator containers")
	}
	container, ok := containers[0].(map[string]any)
	if !ok {
		return fmt.Errorf("invalid Operator container")
	}
	rawArgs, _ := container["args"].([]any)
	enabled := false
	for _, arg := range rawArgs {
		if arg == "-membership" {
			enabled = true
		}
	}
	if enable && !enabled {
		n, _, _ := unstructured.NestedInt64(dep.Object, "spec", "replicas")
		strategy, _, _ := unstructured.NestedString(dep.Object, "spec", "strategy", "type")
		if n != 1 || strategy != "Recreate" {
			return fmt.Errorf("single Recreate Operator required")
		}
		rawArgs = append(rawArgs, "-membership")
		container["args"] = rawArgs
		unstructured.SetNestedSlice(dep.Object, containers, "spec", "template", "spec", "containers")
		if _, e = deps.Update(ctx, dep, metav1.UpdateOptions{}); e != nil {
			return e
		}
		fmt.Println("STEP membership coordinator enabled on single Operator")
		enabled = true
	}
	if !enabled {
		return fmt.Errorf("Operator membership is disabled")
	}
	if want == 0 {
		want = int(count)
	}
	if want != 3 && want != 5 {
		return fmt.Errorf("acceptance target must be 3 or 5")
	}
	old, _, _ := unstructured.NestedInt64(cr.Object, "spec", "replicas")
	if old != int64(want) {
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"uid": cr.GetUID(), "resourceVersion": cr.GetResourceVersion()}, "spec": map[string]any{"replicas": want}})
		if _, e = crs.Patch(ctx, cr.GetName(), types.MergePatchType, patch, metav1.PatchOptions{}); e != nil {
			return e
		}
		fmt.Printf("STEP CR replicas %d -> %d; Operator owns individual ConfChange/Pod steps\n", old, want)
	}
	last := ""
	previous := int(count)
	restarted := false
	for {
		current, e := crs.Get(ctx, "threshold", metav1.GetOptions{})
		if e != nil {
			return e
		}
		if current.GetUID() != cr.GetUID() {
			return fmt.Errorf("CR identity changed")
		}
		desired, _, _ := unstructured.NestedInt64(current.Object, "spec", "replicas")
		if desired != int64(want) {
			return fmt.Errorf("another writer changed desired count")
		}
		sts, e = stsClient.Get(ctx, "threshold", metav1.GetOptions{})
		if e != nil {
			return e
		}
		count, _, _ = unstructured.NestedInt64(sts.Object, "spec", "replicas")
		ready, _, _ := unstructured.NestedInt64(sts.Object, "status", "readyReplicas")
		if int(count)-previous > 1 || previous-int(count) > 1 {
			return fmt.Errorf("observed multi-Pod step: %d -> %d", previous, count)
		}
		previous = int(count)
		if restartAtFour && count == 4 && !restarted {
			if e := restartOperatorPod(ctx, c); e != nil {
				return e
			}
			restarted = true
		}
		ids, _, _ := unstructured.NestedStringSlice(current.Object, "status", "membership", "ids")
		// 转换阶段允许短暂不可达；不据此误判完成。超时后保留现场，不逆向提交
		// 删除成员、不删除卷，交由下一次协调或诊断继续推进。
		view, e = membershipView(ctx, c, cfg, int(count))
		state := fmt.Sprintf("pods=%d ready=%d ids=%v", count, ready, ids)
		stable := e == nil && int(count) == want && ready == count && len(ids) == want && len(view.Members) == want
		if e == nil {
			learner := []uint64{}
			for _, m := range view.Members {
				if m.Learner {
					learner = append(learner, m.Id)
					stable = false
				}
			}
			state += fmt.Sprintf(" leader=%d members=%d learners=%v retired=%v", view.Leader, len(view.Members), learner, view.RetiredIds)
			if stable {
				for _, id := range ids {
					parsed, _ := strconv.ParseUint(id, 10, 64)
					found := false
					for _, m := range view.Members {
						if m.Id == parsed {
							found = true
						}
					}
					if !found {
						return fmt.Errorf("persisted identity differs from actual membership")
					}
				}
			}
		} else {
			state += " membership=temporarily-unavailable"
		}
		if state != last {
			fmt.Println("OBSERVE " + state)
			last = state
		}
		if stable {
			for name, uid := range retained {
				p, e := pvcClient.Get(ctx, name, metav1.GetOptions{})
				if e != nil {
					return e
				}
				if p.GetUID() != uid {
					return fmt.Errorf("retained PVC replaced: %s", name)
				}
			}
			for ordinal := want; ordinal < 5; ordinal++ {
				_, e := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns).Get(ctx, fmt.Sprintf("threshold-%d", ordinal), metav1.GetOptions{})
				if !apierrors.IsNotFound(e) {
					stable = false
					break
				}
			}
			if !stable {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(2 * time.Second):
				}
				continue
			}
			if restartAtFour && !restarted {
				return fmt.Errorf("four-Pod restart injection was not observed")
			}
			fmt.Printf("PASS actual %d-voter/%d-Ready-Pod convergence; ids=%v retired=%v\n", want, want, ids, view.RetiredIds)
			fmt.Printf("PASS %d pre-existing PVC UIDs unchanged; removed Pods absent\n", len(retained))
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("scaling not converged: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}
