package main

import (
	"context"
	"encoding/json"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"time"
)

const serverImage = "chengzhangpei/threshold-server@sha256:5a700359e04fde693b3f3e98674e9add9cab0ea0287025cd05356be1538a20d8"

func podReady(p *unstructured.Unstructured) bool {
	if p.GetDeletionTimestamp() != nil {
		return false
	}
	conditions, _, _ := unstructured.NestedSlice(p.Object, "status", "conditions")
	for _, v := range conditions {
		m, ok := v.(map[string]any)
		if ok && m["type"] == "Ready" && m["status"] == "True" {
			return true
		}
	}
	return false
}

// upgradeOne 明确只升级一个原始节点。OnDelete 不会替我们滚动，故先等待
// Operator 生成新模板，再用 UID 前置条件删除指定 Pod；绝不删除持久卷。
// 每次调用都要求三个现有 Pod Ready，防止连续删除两个成员损失多数派。
func upgradeOne(ctx context.Context, c dynamic.Interface, ordinal int) error {
	if ordinal < 0 || ordinal > 2 {
		return fmt.Errorf("only original ordinal 0..2 may be upgraded")
	}
	ns := "threshold-system"
	crs := c.Resource(schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}).Namespace(ns)
	cr, e := crs.Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	replicas, _, _ := unstructured.NestedInt64(cr.Object, "spec", "replicas")
	if replicas != 3 || cr.GetDeletionTimestamp() != nil {
		return fmt.Errorf("upgrade requires non-deleting three-node CR")
	}
	pods := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	stsClient := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}).Namespace(ns)
	sts, e := stsClient.Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	strategy, _, _ := unstructured.NestedString(sts.Object, "spec", "updateStrategy", "type")
	if strategy != "OnDelete" {
		return fmt.Errorf("expected OnDelete")
	}
	var old *unstructured.Unstructured
	for i := 0; i < 3; i++ {
		p, e := pods.Get(ctx, fmt.Sprintf("threshold-%d", i), metav1.GetOptions{})
		if e != nil {
			return e
		}
		if !podReady(p) {
			return fmt.Errorf("threshold-%d not Ready; refuse restart", i)
		}
		owned := false
		for _, owner := range p.GetOwnerReferences() {
			if owner.UID == sts.GetUID() && owner.Kind == "StatefulSet" {
				owned = true
			}
		}
		if !owned {
			return fmt.Errorf("foreign Pod ownership")
		}
		if i == ordinal {
			old = p
		}
	}
	pvcClient := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(ns)
	pvcUID := map[string]types.UID{}
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("data-threshold-%d", i)
		p, e := pvcClient.Get(ctx, name, metav1.GetOptions{})
		if e != nil {
			return e
		}
		pvcUID[name] = p.GetUID()
	}
	current, _, _ := unstructured.NestedString(cr.Object, "spec", "image")
	if current != serverImage {
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": cr.GetResourceVersion(), "uid": cr.GetUID()}, "spec": map[string]any{"image": serverImage}})
		if _, e = crs.Patch(ctx, cr.GetName(), types.MergePatchType, patch, metav1.PatchOptions{}); e != nil {
			return e
		}
		fmt.Println("STEP CR server image updated; waiting for Operator template")
	}
	for {
		s, e := stsClient.Get(ctx, "threshold", metav1.GetOptions{})
		if e != nil {
			return e
		}
		containers, _, _ := unstructured.NestedSlice(s.Object, "spec", "template", "spec", "containers")
		if len(containers) == 1 {
			m, _ := containers[0].(map[string]any)
			if m["image"] == serverImage {
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	existing, _, _ := unstructured.NestedSlice(old.Object, "spec", "containers")
	if len(existing) == 1 {
		m, _ := existing[0].(map[string]any)
		if m["image"] == serverImage {
			fmt.Printf("PASS threshold-%d already uses new Server and is Ready\n", ordinal)
			return nil
		}
	}
	uid := old.GetUID()
	if e = pods.Delete(ctx, old.GetName(), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); e != nil {
		return e
	}
	fmt.Printf("STEP restarting only threshold-%d; PVC retained\n", ordinal)
	for {
		p, e := pods.Get(ctx, old.GetName(), metav1.GetOptions{})
		if e != nil && !apierrors.IsNotFound(e) {
			return e
		}
		if e == nil && p.GetUID() != uid && podReady(p) {
			items, _, _ := unstructured.NestedSlice(p.Object, "spec", "containers")
			m, _ := items[0].(map[string]any)
			if m["image"] != serverImage {
				return fmt.Errorf("replacement uses unexpected image")
			}
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("replacement not Ready: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
	for name, uid := range pvcUID {
		p, e := pvcClient.Get(ctx, name, metav1.GetOptions{})
		if e != nil {
			return e
		}
		if p.GetUID() != uid {
			return fmt.Errorf("PVC identity changed: %s", name)
		}
	}
	fmt.Printf("PASS threshold-%d upgraded and Ready; all three PVC UIDs unchanged\n", ordinal)
	return nil
}
