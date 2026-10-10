package main

import (
	"context"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"strconv"
	"time"
)

// restartOperatorPod 只删除已就绪、属于当前单实例 Deployment 的 Operator
// Pod。ReplicaSet 自动重建，既有 CR status、网关成员与 PVC 均不修改。
// 这是显式的验收故障注入，不属于 Operator 的运行权限。
func restartOperatorPod(ctx context.Context, c dynamic.Interface) error {
	ns := "threshold-system"
	dep, e := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace(ns).Get(ctx, "threshold-operator", metav1.GetOptions{})
	if e != nil {
		return e
	}
	count, _, _ := unstructured.NestedInt64(dep.Object, "spec", "replicas")
	if count != 1 {
		return fmt.Errorf("single Operator required for restart injection")
	}
	pods := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	list, e := pods.List(ctx, metav1.ListOptions{})
	if e != nil {
		return e
	}
	for _, pod := range list.Items {
		for _, owner := range pod.GetOwnerReferences() {
			if owner.Kind != "ReplicaSet" {
				continue
			}
			rs, e := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}).Namespace(ns).Get(ctx, owner.Name, metav1.GetOptions{})
			if e != nil {
				return e
			}
			owned := false
			for _, parent := range rs.GetOwnerReferences() {
				if parent.UID == dep.GetUID() && parent.Kind == "Deployment" {
					owned = true
				}
			}
			if !owned {
				continue
			}
			if rs.GetUID() != owner.UID || !podReady(&pod) {
				return fmt.Errorf("Operator Pod is not ready or ownership changed")
			}
			uid := pod.GetUID()
			if e = pods.Delete(ctx, pod.GetName(), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); e != nil {
				return e
			}
			fmt.Println("INJECT Operator Pod restart at four-Pod transition; checkpoint and PVC retained")
			return nil
		}
	}
	return fmt.Errorf("Operator Pod not found")
}

// restartLeaderPod 通过已认证成员视图识别真实 Leader，不把 threshold-0
// 写死成 Leader。仅在全部成员 Pod 就绪时进行单节点故障注入；原 PVC
// 不变，观察新 Leader 出现且旧成员从持久状态恢复后才算完成。
func restartLeaderPod(ctx context.Context, c dynamic.Interface, cfg *rest.Config) error {
	ns := "threshold-system"
	sts, e := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}).Namespace(ns).Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	count, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
	cr, e := c.Resource(schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}).Namespace(ns).Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	ids, _, _ := unstructured.NestedStringSlice(cr.Object, "status", "membership", "ids")
	if int(count) != len(ids) || count < 3 {
		return fmt.Errorf("stable persisted layout required")
	}
	view, e := membershipView(ctx, c, cfg, int(count))
	if e != nil {
		return e
	}
	ordinal := -1
	for i, id := range ids {
		parsed, _ := strconv.ParseUint(id, 10, 64)
		if parsed == view.Leader {
			ordinal = i
		}
	}
	if ordinal < 0 {
		return fmt.Errorf("Leader is outside managed layout")
	}
	pods := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	var oldUID types.UID
	for i := 0; i < int(count); i++ {
		p, e := pods.Get(ctx, fmt.Sprintf("threshold-%d", i), metav1.GetOptions{})
		if e != nil {
			return e
		}
		if !podReady(p) {
			return fmt.Errorf("all Pods must be Ready before fault injection")
		}
		owner := metav1.GetControllerOf(p)
		if owner == nil || owner.UID != sts.GetUID() {
			return fmt.Errorf("Pod belongs to another StatefulSet")
		}
		if i == ordinal {
			oldUID = p.GetUID()
		}
	}
	pvcClient := c.Resource(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(ns)
	pvc, e := pvcClient.Get(ctx, fmt.Sprintf("data-threshold-%d", ordinal), metav1.GetOptions{})
	if e != nil {
		return e
	}
	pvcUID := pvc.GetUID()
	if e = pods.Delete(ctx, fmt.Sprintf("threshold-%d", ordinal), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &oldUID}}); e != nil {
		return e
	}
	fmt.Printf("INJECT restarting current Leader id=%d Pod=threshold-%d; PVC retained\n", view.Leader, ordinal)
	changed := false
	for {
		now, e := membershipView(ctx, c, cfg, int(count))
		if e == nil && now.Leader != view.Leader {
			if !changed {
				fmt.Printf("OBSERVE new Leader id=%d commit=%d applied=%d\n", now.Leader, now.Commit, now.Applied)
			}
			changed = true
		}
		p, e := pods.Get(ctx, fmt.Sprintf("threshold-%d", ordinal), metav1.GetOptions{})
		if e == nil && p.GetUID() != oldUID && podReady(p) && changed {
			pvc, e := pvcClient.Get(ctx, fmt.Sprintf("data-threshold-%d", ordinal), metav1.GetOptions{})
			if e != nil {
				return e
			}
			if pvc.GetUID() != pvcUID {
				return fmt.Errorf("Leader PVC changed")
			}
			fmt.Println("PASS Leader changed and original member recovered with unchanged PVC")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
