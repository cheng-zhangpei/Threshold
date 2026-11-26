package lifecycle

import (
	"Threshold/operator/internal/observation"
	"Threshold/operator/internal/resources"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"strconv"
)

type Session interface {
	View(context.Context) (View, error)
	Change(context.Context, string, string, uint64, string, uint64) error
	Close() error
}
type Connector interface {
	ConnectMembership(context.Context, *unstructured.Unstructured) (Session, error)
}
type LayoutWriter interface {
	PrepareLayout(context.Context, *unstructured.Unstructured, int, []uint64) ([]resources.Object, error)
	EnsureLayout(context.Context, *unstructured.Unstructured, []resources.Object) error
}
type Reconciler struct {
	Client    dynamic.Interface
	Observed  *observation.Cache
	Writer    LayoutWriter
	Connector Connector
}

var crResource = schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}
var stsResource = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}
var podResource = schema.GroupVersionResource{Version: "v1", Resource: "pods"}

// guard 不能把缓存快照当成当前写入授权。每次外部变更前复查父对象，防止
// 已知过期 generation 或同名重建；跨 API/RPC 仍不是原子事务，由下一轮收敛。
func (r *Reconciler) guard(ctx context.Context, cr *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	now, e := r.Client.Resource(crResource).Namespace(cr.GetNamespace()).Get(ctx, cr.GetName(), metav1.GetOptions{})
	if e != nil {
		return nil, e
	}
	if now.GetUID() != cr.GetUID() || now.GetGeneration() != cr.GetGeneration() || now.GetDeletionTimestamp() != nil {
		return nil, fmt.Errorf("parent changed during membership coordination")
	}
	return now, nil
}
func savedIDs(cr *unstructured.Unstructured) ([]uint64, error) {
	raw, _, e := unstructured.NestedStringSlice(cr.Object, "status", "membership", "ids")
	if e != nil {
		return nil, e
	}
	ids := make([]uint64, len(raw))
	for i, s := range raw {
		ids[i], e = strconv.ParseUint(s, 10, 64)
		if e != nil {
			return nil, fmt.Errorf("invalid persisted member ID")
		}
	}
	return ids, nil
}
func (r *Reconciler) save(ctx context.Context, cr *unstructured.Unstructured, ids []uint64) error {
	now, e := r.guard(ctx, cr)
	if e != nil {
		return e
	}
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = strconv.FormatUint(id, 10)
	}
	raw, e := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": now.GetResourceVersion(), "uid": string(now.GetUID())}, "status": map[string]any{"membership": map[string]any{"ids": values}}})
	if e != nil {
		return e
	}
	_, e = r.Client.Resource(crResource).Namespace(cr.GetNamespace()).Patch(ctx, cr.GetName(), types.MergePatchType, raw, metav1.PatchOptions{}, "status")
	return e
}
func (r *Reconciler) ensure(ctx context.Context, cr *unstructured.Unstructured, count int, ids []uint64) error {
	// 将要挂载的叶子证书必须已经存在且有效，不能先创建不可启动的 Pod 再补材料。
	if e := r.certificates(ctx, cr, len(ids)); e != nil {
		return e
	}
	desired, e := r.Writer.PrepareLayout(ctx, cr, count, ids)
	if e != nil {
		return e
	}
	if _, e = r.guard(ctx, cr); e != nil {
		return e
	}
	return r.Writer.EnsureLayout(ctx, cr, desired)
}
func (r *Reconciler) Reconcile(ctx context.Context, cr *unstructured.Unstructured) error {
	live, e := r.guard(ctx, cr)
	if e != nil {
		return e
	}
	want64, found, e := unstructured.NestedInt64(live.Object, "spec", "replicas")
	if e != nil {
		return e
	}
	if !found {
		want64 = 3
	}
	if want64 < 3 || want64 > 9 || want64%2 == 0 {
		return fmt.Errorf("replicas must be 3,5,7 or 9")
	}
	want := int(want64)
	ids, e := savedIDs(live)
	if e != nil {
		return e
	}
	sts, e := observation.Read(ctx, r.Observed, r.Client, stsResource, cr.GetNamespace(), cr.GetName())
	absent := apierrors.IsNotFound(e)
	if e != nil && !absent {
		return e
	}
	if len(ids) == 0 { // 第一轮先持久化初始身份；不能用空 status 掩盖既有扩容状态。
		if !absent {
			n, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
			if n != 3 {
				return fmt.Errorf("existing workload requires membership layout recovery")
			}
		}
		if e = r.save(ctx, cr, []uint64{1, 2, 3}); e != nil {
			return e
		}
		return Pending{"initial identities saved"}
	}
	if absent {
		if len(ids) != 3 {
			return fmt.Errorf("missing StatefulSet with non-initial layout; explicit recovery required")
		}
		if e = r.ensure(ctx, cr, 3, ids); e != nil {
			return e
		}
		return Pending{"bootstrap three voters"}
	}
	owner := metav1.GetControllerOf(sts)
	if owner == nil || owner.UID != cr.GetUID() {
		return fmt.Errorf("foreign StatefulSet")
	}
	count64, _, e := unstructured.NestedInt64(sts.Object, "spec", "replicas")
	if e != nil || count64 < 3 || count64 > 9 {
		return fmt.Errorf("invalid current Pod count")
	}
	count := int(count64)
	// 周边资源被误删时先修复同数量布局，不增加 Pod、不改变 Raft 成员。
	// 否则 Headless Service 缺失会让 Leader 发现一直失败，协调者无法自愈。
	for _, child := range []struct {
		resource schema.GroupVersionResource
		name     string
	}{
		{schema.GroupVersionResource{Version: "v1", Resource: "services"}, cr.GetName() + "-peer"},
		{schema.GroupVersionResource{Version: "v1", Resource: "services"}, cr.GetName() + "-client"},
		{schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}, cr.GetName() + "-config"},
	} {
		_, err := observation.Read(ctx, r.Observed, r.Client, child.resource, cr.GetNamespace(), child.name)
		if apierrors.IsNotFound(err) {
			if e = r.ensure(ctx, cr, count, ids); e != nil {
				return e
			}
			return Pending{"restore missing child without scaling"}
		}
		if err != nil {
			return err
		}
	}
	ready, exists := map[int]bool{}, map[int]bool{}
	for i := 0; i < len(ids); i++ {
		pod, e := observation.Read(ctx, r.Observed, r.Client, podResource, cr.GetNamespace(), fmt.Sprintf("%s-%d", cr.GetName(), i))
		if apierrors.IsNotFound(e) {
			continue
		}
		if e != nil {
			return e
		}
		owner := metav1.GetControllerOf(pod)
		if owner == nil || owner.UID != sts.GetUID() {
			return fmt.Errorf("foreign Pod at ordinal %d", i)
		}
		exists[i] = true
		ready[i] = observation.PodReady(pod)
	}
	// Leader 可能位于新 Pod，连接器使用已保存身份，而非固定遍历前三个地址。
	session, e := r.Connector.ConnectMembership(ctx, live)
	if e != nil {
		return e
	}
	defer session.Close()
	view, e := session.View(ctx)
	if e != nil {
		return e
	}
	for _, m := range view.Members {
		for ordinal, id := range ids {
			if m.ID == id && m.Endpoint != "" && m.Endpoint != fmt.Sprintf("%s-%d.%s-peer:7001", cr.GetName(), ordinal, cr.GetName()) {
				return fmt.Errorf("member endpoint differs from managed Pod identity")
			}
		}
	}
	step, e := Plan(want, count, ids, view, ready, exists)
	if e != nil {
		return e
	}
	switch step.Kind {
	case Save:
		if e = r.save(ctx, cr, step.IDs); e != nil {
			return e
		}
	case Ensure:
		if e = r.ensure(ctx, cr, step.Count, step.IDs); e != nil {
			return e
		}
	case Add, Promote, Remove:
		// 缓存用于规划；会改变投票权的动作不能仅依赖可能滞后的 Pod Ready。
		if r.Observed != nil && (step.Kind == Promote || step.Kind == Remove) {
			first, end := step.Ordinal, step.Ordinal+1
			if step.Kind == Remove {
				first, end = 0, step.Ordinal
			}
			for i := first; i < end; i++ {
				pod, err := r.Client.Resource(podResource).Namespace(cr.GetNamespace()).Get(ctx, fmt.Sprintf("%s-%d", cr.GetName(), i), metav1.GetOptions{})
				if apierrors.IsNotFound(err) {
					return Pending{"waiting for live Pod readiness"}
				}
				if err != nil {
					return err
				}
				owner := metav1.GetControllerOf(pod)
				if owner == nil || owner.UID != sts.GetUID() || !observation.PodReady(pod) {
					return Pending{"waiting for live Pod readiness"}
				}
			}
		}
		if step.Kind == Add {
			if e = r.certificates(ctx, cr, len(ids)); e != nil {
				return e
			}
			if _, e = r.Writer.PrepareLayout(ctx, cr, count, ids); e != nil {
				return e
			}
			// 在 ConfChange 前核对将被复用的卷身份。不同 CR 的保留卷不能接管；
			// 同一 CR 的旧卷会使用新 member-ID 数据目录，不覆盖旧数据。
			pvc, e := r.Client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(cr.GetNamespace()).Get(ctx, fmt.Sprintf("data-%s-%d", cr.GetName(), step.Ordinal), metav1.GetOptions{})
			if e != nil && !apierrors.IsNotFound(e) {
				return e
			}
			if e == nil && (pvc.GetDeletionTimestamp() != nil || pvc.GetLabels()["threshold.io/cluster-uid"] != string(cr.GetUID())) {
				return fmt.Errorf("new member PVC belongs to another identity or is deleting")
			}
		}
		if _, e = r.guard(ctx, cr); e != nil {
			return e
		}
		endpoint := ""
		if step.Kind == Add {
			endpoint = fmt.Sprintf("%s-%d.%s-peer:7001", cr.GetName(), step.Ordinal, cr.GetName())
		}
		// request ID 与成员生命周期绑定，不跟 generation 绑定：响应丢失/目标更新
		// 后仍可命中同一 Raft receipt；退役成员使用新 ID，不会碰撞旧请求。
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%s", cr.GetUID(), step.ID, step.Kind)))
		if e = session.Change(ctx, fmt.Sprintf("operator-%x", digest), step.Kind, step.ID, endpoint, step.ExpectedConfVersion); e != nil {
			return e
		}
	case Stable:
		return r.ensure(ctx, cr, count, ids)
	}
	return Pending{step.Kind}
}
