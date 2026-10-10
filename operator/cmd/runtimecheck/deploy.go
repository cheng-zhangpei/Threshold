package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// deployOperator 是本地 demo 的显式部署步骤，不打包进运行镜像。只更新单实例
// Operator 与专用只读凭据 Secret，不修改业务 StatefulSet、CR 镜像或 PVC。
func deployOperator(ctx context.Context, client dynamic.Interface, cfg *rest.Config, image, ca, token string) error {
	if !regexp.MustCompile(`^chengzhangpei/threshold-operator@sha256:[a-f0-9]{64}$`).MatchString(image) {
		return fmt.Errorf("tested fixed Operator digest required")
	}
	ns := "threshold-system"
	deps := client.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace(ns)
	dep, e := deps.Get(ctx, "threshold-operator", metav1.GetOptions{})
	if e != nil {
		return e
	}
	count, _, _ := unstructured.NestedInt64(dep.Object, "spec", "replicas")
	strategy, _, _ := unstructured.NestedString(dep.Object, "spec", "strategy", "type")
	if count != 1 || strategy != "Recreate" || dep.GetDeletionTimestamp() != nil {
		return fmt.Errorf("single Recreate Operator deployment required")
	}
	containers, _, e := unstructured.NestedSlice(dep.Object, "spec", "template", "spec", "containers")
	if e != nil || len(containers) != 1 {
		return fmt.Errorf("unexpected Operator containers")
	}
	container, ok := containers[0].(map[string]any)
	if !ok || container["name"] != "operator" {
		return fmt.Errorf("unexpected Operator container")
	}
	// 命名冲突不能接管。既有独立 Secret 必须是本工具创建、且属于同一 Deployment。
	secrets := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}).Namespace(ns)
	secret, e := secrets.Get(ctx, "threshold-operator-control", metav1.GetOptions{})
	if apierrors.IsNotFound(e) {
		secret = &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque"}}
		secret.SetName("threshold-operator-control")
		secret.SetNamespace(ns)
		secret.SetLabels(map[string]string{"threshold.io/purpose": "operator-control-demo"})
		secret.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: dep.GetName(), UID: dep.GetUID()}})
	} else if e != nil {
		return e
	} else {
		owned := false
		for _, owner := range secret.GetOwnerReferences() {
			if owner.UID == dep.GetUID() && owner.Kind == "Deployment" {
				owned = true
			}
		}
		if !owned || secret.GetLabels()["threshold.io/purpose"] != "operator-control-demo" || secret.GetDeletionTimestamp() != nil {
			return fmt.Errorf("refusing foreign control credential Secret")
		}
	}
	unstructured.SetNestedStringMap(secret.Object, map[string]string{"ca.crt": base64.StdEncoding.EncodeToString([]byte(ca)), "token": base64.StdEncoding.EncodeToString([]byte(token))}, "data")
	if secret.GetResourceVersion() == "" {
		_, e = secrets.Create(ctx, secret, metav1.CreateOptions{})
	} else {
		_, e = secrets.Update(ctx, secret, metav1.UpdateOptions{})
	}
	if e != nil {
		return fmt.Errorf("control credential Secret write failed")
	}
	volumeName := "threshold-control"
	mountPath := "/etc/threshold-control/threshold-system/threshold"
	volumes, _, e := unstructured.NestedSlice(dep.Object, "spec", "template", "spec", "volumes")
	if e != nil {
		return e
	}
	volumeFound := false
	for _, v := range volumes {
		if m, ok := v.(map[string]any); ok && m["name"] == volumeName {
			secret, ok := m["secret"].(map[string]any)
			if !ok || secret["secretName"] != "threshold-operator-control" {
				return fmt.Errorf("control volume conflict")
			}
			volumeFound = true
		}
	}
	if !volumeFound {
		volumes = append(volumes, map[string]any{"name": volumeName, "secret": map[string]any{"secretName": "threshold-operator-control", "defaultMode": int64(0440)}})
	}
	mounts, _, _ := unstructured.NestedSlice(container, "volumeMounts")
	mountFound := false
	for _, v := range mounts {
		if m, ok := v.(map[string]any); ok && (m["name"] == volumeName || m["mountPath"] == mountPath) {
			if m["name"] != volumeName || m["mountPath"] != mountPath || m["readOnly"] != true {
				return fmt.Errorf("control mount conflict")
			}
			mountFound = true
		}
	}
	if !mountFound {
		mounts = append(mounts, map[string]any{"name": volumeName, "mountPath": mountPath, "readOnly": true})
	}
	container["volumeMounts"] = mounts
	container["image"] = image
	container["args"] = []any{"-in-cluster", "-namespace", "$(POD_NAMESPACE)", "-apply", "-runtime-credentials", "/etc/threshold-control"}
	containers[0] = container
	unstructured.SetNestedSlice(dep.Object, containers, "spec", "template", "spec", "containers")
	unstructured.SetNestedSlice(dep.Object, volumes, "spec", "template", "spec", "volumes")
	group, found, e := unstructured.NestedInt64(dep.Object, "spec", "template", "spec", "securityContext", "fsGroup")
	if e != nil || found && group != 10001 {
		return fmt.Errorf("unexpected fsGroup")
	}
	unstructured.SetNestedField(dep.Object, int64(10001), "spec", "template", "spec", "securityContext", "fsGroup")
	// UPDATE 携带读取的 resourceVersion，保留其余安全约束；不 Force、不删资源。
	if _, e = deps.Update(ctx, dep, metav1.UpdateOptions{}); e != nil {
		return fmt.Errorf("Operator deployment update: %w", e)
	}
	hc, e := rest.HTTPClientFor(cfg)
	if e != nil {
		return e
	}
	defer hc.CloseIdleConnections()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) {
		if e = ctx.Err(); e != nil {
			return e
		}
		pods, e := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=threshold-operator"})
		if e != nil {
			return e
		}
		if len(pods.Items) == 1 {
			pod := pods.Items[0]
			list, _, _ := unstructured.NestedSlice(pod.Object, "spec", "containers")
			statuses, _, _ := unstructured.NestedSlice(pod.Object, "status", "containerStatuses")
			if len(list) == 1 && len(statuses) == 1 && list[0].(map[string]any)["image"] == image && statuses[0].(map[string]any)["ready"] == true && pod.GetDeletionTimestamp() == nil {
				req, e := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.Host, "/")+"/api/v1/namespaces/"+ns+"/pods/"+pod.GetName()+"/log?container=operator&tailLines=100", nil)
				if e != nil {
					return e
				}
				resp, e := hc.Do(req)
				if e == nil {
					raw, e := io.ReadAll(io.LimitReader(resp.Body, 65536))
					resp.Body.Close()
					if e == nil && resp.StatusCode == 200 && strings.Contains(string(raw), "cache synced:") {
						return nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("new Operator did not become ready/cache-synced; inspect image pull and Pod events; business Pods/PVC untouched")
}
