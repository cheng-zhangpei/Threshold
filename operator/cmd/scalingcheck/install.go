package main

import (
	"context"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"os"
	"regexp"
	"strings"
	"time"
)

// installContract 用最新源码里的契约更新既有对象，保留 UID/RV，不重建 CRD
// 或业务资源。这里只增加扩容需要的 status patch、Pod/Secret get，未给
// Operator Pod/PVC delete 或 Secret list/watch，也不开启 -membership。
func installContract(ctx context.Context, c dynamic.Interface) error {
	b, e := os.ReadFile("config/crd/threshold.io_thresholdclusters.yaml")
	if e != nil {
		return e
	}
	var desired unstructured.Unstructured
	if e = yamlutil.NewYAMLOrJSONDecoder(strings.NewReader(string(b)), 4096).Decode(&desired.Object); e != nil {
		return e
	}
	resource := c.Resource(schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"})
	current, e := resource.Get(ctx, desired.GetName(), metav1.GetOptions{})
	if e != nil {
		return e
	}
	current.Object["spec"] = desired.Object["spec"]
	if _, e = resource.Update(ctx, current, metav1.UpdateOptions{}); e != nil {
		return e
	}
	b, e = os.ReadFile("config/rbac/operator.yaml")
	if e != nil {
		return e
	}
	decoder := yamlutil.NewYAMLOrJSONDecoder(strings.NewReader(string(b)), 4096)
	for {
		var obj unstructured.Unstructured
		if e = decoder.Decode(&obj.Object); e != nil {
			return fmt.Errorf("Role not found in source: %w", e)
		}
		if obj.GetKind() != "Role" {
			continue
		}
		roleClient := c.Resource(schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}).Namespace("threshold-system")
		role, e := roleClient.Get(ctx, "threshold-operator", metav1.GetOptions{})
		if e != nil {
			return e
		}
		role.Object["rules"] = obj.Object["rules"]
		if _, e = roleClient.Update(ctx, role, metav1.UpdateOptions{}); e != nil {
			return e
		}
		break
	}
	fmt.Println("PASS scaling CRD schema/status and least-privilege Role installed; membership remains disabled")
	return nil
}

func upgradeOperator(ctx context.Context, c dynamic.Interface, image string) error {
	if !regexp.MustCompile(`^chengzhangpei/threshold-operator@sha256:[a-f0-9]{64}$`).MatchString(image) {
		return fmt.Errorf("fixed project Operator digest required")
	}
	resource := c.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace("threshold-system")
	dep, e := resource.Get(ctx, "threshold-operator", metav1.GetOptions{})
	if e != nil {
		return e
	}
	count, _, _ := unstructured.NestedInt64(dep.Object, "spec", "replicas")
	strategy, _, _ := unstructured.NestedString(dep.Object, "spec", "strategy", "type")
	if count != 1 || strategy != "Recreate" || dep.GetDeletionTimestamp() != nil {
		return fmt.Errorf("single Recreate Operator required")
	}
	containers, _, _ := unstructured.NestedSlice(dep.Object, "spec", "template", "spec", "containers")
	if len(containers) != 1 {
		return fmt.Errorf("unexpected containers")
	}
	container, ok := containers[0].(map[string]any)
	if !ok || container["name"] != "operator" {
		return fmt.Errorf("unexpected container")
	}
	container["image"] = image
	unstructured.SetNestedSlice(dep.Object, containers, "spec", "template", "spec", "containers")
	updated, e := resource.Update(ctx, dep, metav1.UpdateOptions{})
	if e != nil {
		return e
	}
	fmt.Println("STEP Operator image updated; unchanged args and security settings")
	for {
		current, e := resource.Get(ctx, dep.GetName(), metav1.GetOptions{})
		if e != nil {
			return e
		}
		observed, _, _ := unstructured.NestedInt64(current.Object, "status", "observedGeneration")
		ready, _, _ := unstructured.NestedInt64(current.Object, "status", "readyReplicas")
		updatedCount, _, _ := unstructured.NestedInt64(current.Object, "status", "updatedReplicas")
		if observed >= updated.GetGeneration() && ready == 1 && updatedCount == 1 {
			fmt.Println("PASS new single Operator Ready")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
