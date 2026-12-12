package runtimepolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// status 只是最近一次观测，不是 Raft 的真值；补丁只拥有 runtimePolicy 子树。
func (r *Reconciler) report(ctx context.Context, cr *unstructured.Unstructured, state string, version uint64) error {
	client := r.Client.Resource(resource).Namespace(cr.GetNamespace())
	live, err := client.Get(ctx, cr.GetName(), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if live.GetUID() != cr.GetUID() || live.GetGeneration() != cr.GetGeneration() || live.GetDeletionTimestamp() != nil {
		return fmt.Errorf("stale runtime status observation")
	}
	next := map[string]any{"observedGeneration": cr.GetGeneration(), "state": state, "version": strconv.FormatUint(version, 10)}
	old, _, err := unstructured.NestedMap(live.Object, "status", "runtimePolicy")
	if err != nil {
		return err
	}
	if old["observedGeneration"] == next["observedGeneration"] && old["state"] == state && old["version"] == next["version"] {
		return nil
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"uid": string(cr.GetUID()), "resourceVersion": live.GetResourceVersion()}, "status": map[string]any{"runtimePolicy": next}})
	if err != nil {
		return err
	}
	_, err = client.Patch(ctx, cr.GetName(), types.MergePatchType, patch, metav1.PatchOptions{}, "status")
	return err
}
