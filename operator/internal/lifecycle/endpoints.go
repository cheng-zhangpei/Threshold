package lifecycle

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// 一个 ordinal 只对应当前持久化的 memberID。退役时先摘除，原位置再扩容
// 时即使 DNS 不变也要发布新的 ID。地址只面向集群内，不能下发 Raft 端口。
func (r *Reconciler) publishEndpoints(ctx context.Context, cr *unstructured.Unstructured, ids []uint64, count int, ready map[int]bool, v View, retiring string) error {
	if v.Leader == 0 || len(v.Members) == 0 {
		return fmt.Errorf("discovery: incomplete membership view")
	}
	nodes := []any{}
	for i, id := range ids {
		key := strconv.FormatUint(id, 10)
		if i >= count || !ready[i] || key == retiring || slices.Contains(v.Retired, id) {
			continue
		}
		for _, m := range v.Members {
			if m.ID != id || m.Learner {
				continue
			}
			address := fmt.Sprintf("%s-%d.%s-peer.%s.svc:8443", cr.GetName(), i, cr.GetName(), cr.GetNamespace())
			nodes = append(nodes, map[string]any{"memberID": key, "address": address})
			break
		}
	}
	// 必须区分“尚未发布”和“明确发布空列表”。固定按 ordinal 排序避免反复写 status。
	old, found, err := unstructured.NestedSlice(cr.Object, "status", "membership", "endpoints")
	if err != nil {
		return err
	}
	if found && reflect.DeepEqual(old, nodes) {
		return nil
	}
	return r.checkpoint(ctx, cr, "endpoints", nodes)
}
