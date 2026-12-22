package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"Threshold/operator/internal/observation"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

const fieldManager = "threshold-operator"

// Writer 是显式启用的写入边界。CR 通常从 informer 缓存读取；准备写子资源时，
// 再核对 API Server 中父对象的身份/声明版本，以及子资源的实际归属。
// 这些检查和多个资源的写入不是同一事务，不能保证整个部署原子完成。
type Writer struct {
	client   dynamic.Interface
	Observed *observation.Cache
}

func NewWriter(client dynamic.Interface) *Writer { return &Writer{client: client} }

// Prepare 读取公共模板并生成节点配置。不读取 Secret 内容，也不修改输入 ConfigMap。
// 生成配置更新不等于进程热加载；已有 Pod 仍需受控重启，不能当作运行中策略 API。
func (w *Writer) Prepare(ctx context.Context, cr *unstructured.Unstructured) ([]Object, error) {
	if _, err := Build(cr); err != nil {
		return nil, err
	}
	name, _, _ := unstructured.NestedString(cr.Object, "spec", "configMapName")
	obj, err := observation.Read(ctx, w.Observed, w.client, observation.ConfigMaps, cr.GetNamespace(), name)
	if err != nil {
		return nil, err
	}
	var source core.ConfigMap
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &source); err != nil {
		return nil, err
	}
	return BuildWithBootstrap(cr, &source)
}

// PrepareLayout 与 Prepare 共用模板解析，只改变协调者已经核验过的成员布局。
func (w *Writer) PrepareLayout(ctx context.Context, cr *unstructured.Unstructured, count int, ids []uint64) ([]Object, error) {
	name, _, _ := unstructured.NestedString(cr.Object, "spec", "configMapName")
	obj, err := observation.Read(ctx, w.Observed, w.client, observation.ConfigMaps, cr.GetNamespace(), name)
	if err != nil {
		return nil, err
	}
	var source core.ConfigMap
	if err = runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &source); err != nil {
		return nil, err
	}
	return BuildBootstrapLayout(cr, &source, count, ids)
}

// EnsureLayout 允许一个阶段只增/减一个 Pod；前置 ConfChange 由协调者确认。
// 不导出直接修改 replicas 的 API，也不删除 Pod/PVC 来绕过成员流程。
func (w *Writer) EnsureLayout(ctx context.Context, cr *unstructured.Unstructured, desired []Object) error {
	return w.ensure(ctx, cr, desired, true)
}

// Ensure 让实际资源靠近期望定义：先检查，再创建或 apply，不直接访问 etcd。
// cr 是缓存中的用户声明副本，desired 是 Prepare 的生成结果；currentObjects 是
// 从观察缓存读到的子资源，写入依赖 API Server 的身份/版本前置条件。失败返回给工作队列，
// 不把旧 patch 原样无限重发，也不删除资源来绕过冲突。
func (w *Writer) Ensure(ctx context.Context, cr *unstructured.Unstructured, desired []Object) error {
	return w.ensure(ctx, cr, desired, false)
}
func (w *Writer) ensure(ctx context.Context, cr *unstructured.Unstructured, desired []Object, coordinated bool) error {
	ns := cr.GetNamespace()
	parentResource := schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}
	parent, err := w.client.Resource(parentResource).Namespace(ns).Get(ctx, cr.GetName(), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if parent.GetUID() != cr.GetUID() || parent.GetGeneration() != cr.GetGeneration() || parent.GetDeletionTimestamp() != nil {
		return fmt.Errorf("cached parent changed or is deleting; wait for informer convergence")
	}
	// 同名重建的 CR 具有新 UID，不能自动接管旧 PVC 中的 Raft 状态。
	// 旧数据恢复/接管需单独设计流程，不能把资源名相同当成身份相同。
	// 只有包含 StatefulSet 的布局才管理数据卷；独立控制面没有 PVC。
	count := 0
	for _, item := range desired {
		if item.Desired.GetKind() == "StatefulSet" {
			n, _, _ := unstructured.NestedInt64(item.Desired.Object, "spec", "replicas")
			count = int(n)
		}
	}
	for i := 0; i < count; i++ {
		pvcName := fmt.Sprintf("data-%s-%d", cr.GetName(), i)
		binding, recorded, readErr := unstructured.NestedMap(parent.Object, "status", "membership", "volumes", fmt.Sprint(i))
		if readErr != nil {
			return readErr
		}
		pvc, err := w.client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(ns).Get(ctx, pvcName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			if recorded {
				return fmt.Errorf("recorded PVC %s is missing; explicit recovery required", pvcName)
			}
			continue
		}
		if err != nil {
			return err
		}
		// 给不同的pvc打上标签（用cluster-uid去区分集群，反正pvc串台）
		if pvc.GetLabels()["threshold.io/cluster-uid"] != string(cr.GetUID()) {
			return fmt.Errorf("retained PVC %s belongs to a different cluster incarnation", pvcName)
		}
		// 标签可以复制，UID 才区分同名 PVC 的两次创建。检查当前 API 对象，
		// 不能依赖用于决策的缓存，也不能在发现替换后直接创建/复用新卷。
		pv, _, _ := unstructured.NestedString(pvc.Object, "spec", "volumeName")
		if pvc.GetDeletionTimestamp() != nil || recorded && (binding["name"] != pvcName || binding["uid"] != string(pvc.GetUID()) || binding["volumeName"] != "" && binding["volumeName"] != pv) {
			return fmt.Errorf("recorded PVC %s instance changed or is deleting", pvcName)
		}
	}
	// 写入前先检查全部子资源。已知某个资源归属错误或要求不可变字段迁移时，
	// 尽早返回，避免其他资源已经被创建。但检查之后仍可能发生并发变化。
	currentObjects := make([]*unstructured.Unstructured, len(desired))
	for i, item := range desired { // 这是渴望的状态
		current, err := observation.Read(ctx, w.Observed, w.client, item.Resource, ns, item.Desired.GetName())
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		owner := metav1.GetControllerOf(current)
		if owner == nil || owner.UID != cr.GetUID() || owner.Name != cr.GetName() || owner.Kind != cr.GetKind() || owner.APIVersion != cr.GetAPIVersion() {
			return fmt.Errorf("refusing to adopt %s/%s owned by another identity", item.Desired.GetKind(), item.Desired.GetName())
		}
		if current.GetDeletionTimestamp() != nil {
			return fmt.Errorf("child %s is deleting", current.GetName())
		}
		if err := checkImmutableMode(current, item.Desired, coordinated); err != nil {
			return err
		}
		currentObjects[i] = current
	}
	for i, item := range desired {
		client := w.client.Resource(item.Resource).Namespace(ns)
		if currentObjects[i] == nil {
			// 如果没有资源就创建item
			if _, err := client.Create(ctx, item.Desired.DeepCopy(), metav1.CreateOptions{FieldManager: fieldManager}); err != nil {
				return err
			}
			continue
		}
		// 使用 Server-Side Apply 提交期望字段，不把服务器分配的 ClusterIP/NodePort
		// 一并覆盖为空。DeepCopy 保证给本次请求附加元数据时不污染 Build 的期望对象。
		patch := item.Desired.DeepCopy()
		if patch.GetKind() == "StatefulSet" {
			// volumeClaimTemplates 是原子且不可变的字段，API Server 会给其中的
			// PVC 补上 volumeMode/status 等默认值。上面已经核验存储身份/容量/类
			// 等不可变约束，这里保留刚读到的完整模板，不能用未默认化的新对象
			// 去覆盖它；这不是 Force，也不删除重建 PVC。resourceVersion 仍
			// 保证读取后若有人修改对象，本次提交失败并重新观察。
			claims, found, err := unstructured.NestedSlice(currentObjects[i].Object, "spec", "volumeClaimTemplates")
			if err != nil || !found {
				return fmt.Errorf("existing volume templates unavailable")
			}
			if err := unstructured.SetNestedSlice(patch.Object, claims, "spec", "volumeClaimTemplates"); err != nil {
				return err
			}
		}
		// resourceVersion 来自当前子资源，不是 CR 的版本，也不是我们想生成的新版本。
		// 例如本轮 GET 读到版本 R1，其他控制器随后把对象改成 R2；请求携带 R1，
		// API Server 才能拒绝这次基于旧观察的更新（版本冲突），避免覆盖并发修改。
		// 它是服务器提供的不透明版本标识，只作原样传递/匹配，不解析成自增计数。
		// 本轮即使从 API Server 直接 GET，也不能保证从 GET 到 PATCH 之间无人修改。
		if rv := currentObjects[i].GetResourceVersion(); rv != "" {
			patch.SetResourceVersion(rv)
		}
		// UID 确认“仍是刚才检查过的那个对象”，不只是 URL 中的名称相同。
		// 例如旧 Service 被删除后，同名新 Service 的 UID 不同；携带旧 UID 应被拒绝，
		// 而不是把新 Service 接管过来。这里复用服务器已有 UID，不生成 UID 或改变身份。
		// 版本检查和身份检查针对不同风险；API Server 负责校验，真实集群仍需集成测试。
		if uid := currentObjects[i].GetUID(); uid != "" {
			patch.SetUID(uid)
		}
		data, err := json.Marshal(patch.Object)
		if err != nil {
			return err
		}
		// client.Patch 发出 HTTPS PATCH 到 API Server；ApplyPatchType 表示服务端
		// apply，JSON 请求体也可用。API Server 做认证授权、准入/字段校验、并发和字段
		// 所有权处理，成功后才由存储层持久化；Operator 不直接读写 etcd。
		// FieldManager 标识这些声明字段的管理者，不是登录身份/权限，也不代表某个 Pod。
		// 默认不启用 Force。仅在 API 返回的每个冲突字段都确认为本管理者历史
		// Create/Update 留下的字段时，允许一次带原 UID/RV 的所有权迁移；其他
		// 管理者、缺失证据或版本竞争仍返回错误，不能强制接管外部字段。
		// 请求成功仅表示资源定义已提交；StatefulSet/Service 等控制器还要异步落实，
		// 不能据此判断 Pod Ready、业务可用或 Raft 多数派已建立。
		if _, err := client.Patch(ctx, item.Desired.GetName(), types.ApplyPatchType, data, metav1.PatchOptions{FieldManager: fieldManager}); err != nil {
			if !legacySelfConflict(currentObjects[i], err) {
				return err
			}
			force := true
			if _, err := client.Patch(ctx, item.Desired.GetName(), types.ApplyPatchType, data, metav1.PatchOptions{FieldManager: fieldManager, Force: &force}); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkImmutable(current, desired *unstructured.Unstructured) error {
	return checkImmutableMode(current, desired, false)
}
func checkImmutableMode(current, desired *unstructured.Unstructured, coordinated bool) error {
	if desired.GetKind() == "Deployment" {
		have, _, _ := unstructured.NestedMap(current.Object, "spec", "selector")
		want, _, _ := unstructured.NestedMap(desired.Object, "spec", "selector")
		if !reflect.DeepEqual(have, want) {
			return fmt.Errorf("control plane selector mismatch")
		}
		return nil
	}
	if desired.GetKind() == "ConfigMap" {
		// 不通过删除重建绕过 immutable；配置管理者需要明确处理该冲突。
		immutable, _, _ := unstructured.NestedBool(current.Object, "immutable")
		if immutable && !reflect.DeepEqual(current.Object["data"], desired.Object["data"]) {
			return fmt.Errorf("generated ConfigMap is immutable; explicit migration required")
		}
		return nil
	}
	if desired.GetKind() == "Service" {
		wanted, _, _ := unstructured.NestedString(desired.Object, "spec", "clusterIP")
		actual, _, _ := unstructured.NestedString(current.Object, "spec", "clusterIP")
		if (wanted == "None") != (actual == "None") {
			return fmt.Errorf("service headless identity cannot change in place")
		}
		return nil
	}
	var have, want apps.StatefulSet
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &have); err != nil {
		return err
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(desired.Object, &want); err != nil {
		return err
	}
	if have.Spec.Replicas == nil || (!coordinated && *have.Spec.Replicas != 3) {
		return fmt.Errorf("refusing Pod-count correction without Raft membership orchestration")
	}
	if coordinated && (want.Spec.Replicas == nil || *have.Spec.Replicas < 3 || *have.Spec.Replicas > 9 || *want.Spec.Replicas-*have.Spec.Replicas > 1 || *have.Spec.Replicas-*want.Spec.Replicas > 1) {
		return fmt.Errorf("each coordinated step may change at most one Pod")
	}
	if have.Spec.ServiceName != want.Spec.ServiceName || have.Spec.PodManagementPolicy != want.Spec.PodManagementPolicy || !reflect.DeepEqual(have.Spec.Selector, want.Spec.Selector) || len(have.Spec.VolumeClaimTemplates) != 1 {
		return fmt.Errorf("StatefulSet identity/selector/storage layout requires an explicit migration")
	}
	h, d := have.Spec.VolumeClaimTemplates[0], want.Spec.VolumeClaimTemplates[0]
	hSize, dSize := h.Spec.Resources.Requests["storage"], d.Spec.Resources.Requests["storage"]
	if h.Name != d.Name || !reflect.DeepEqual(h.Spec.StorageClassName, d.Spec.StorageClassName) || !reflect.DeepEqual(h.Spec.AccessModes, d.Spec.AccessModes) || hSize.Cmp(dSize) != 0 || h.Labels["threshold.io/cluster-uid"] != d.Labels["threshold.io/cluster-uid"] {
		return fmt.Errorf("volume template changes are unsupported; no automatic resize or replacement")
	}
	return nil
}
