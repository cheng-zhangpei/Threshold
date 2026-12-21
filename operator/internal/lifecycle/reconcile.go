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
	Transfer(context.Context, uint64, uint64, uint64) error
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
	PublishEndpoints bool
	Client           dynamic.Interface
	Observed         *observation.Cache
	Writer           LayoutWriter
	Connector        Connector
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
	// 这里是Statefulset不存在的时候，这个layout是实际上去操作K8S的资源
	// 至少需要statefulset存在，
	desired, e := r.Writer.PrepareLayout(ctx, cr, count, ids)
	if e != nil {
		return e
	}
	if _, e = r.guard(ctx, cr); e != nil {
		return e
	}
	// 这里实际去发api，该集群内的CR了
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
	// TODO 我们这里暂时还是对replica做一个限制如果replica太大，可能会出问题（没经过测试）
	if want64 < 3 || want64 > 9 || want64%2 == 0 {
		return fmt.Errorf("replicas must be 3,5,7 or 9")
	}
	want := int(want64)

	ids, e := savedIDs(live)
	if e != nil {
		return e
	}
	var journal retirement
	journalFound, e := decodeStatus(live, "retirement", &journal)
	if e != nil {
		return e
	}
	if journalFound && len(ids) == 0 {
		return fmt.Errorf("retirement exists without identity layout; explicit recovery required")
	}
	sts, e := observation.Read(ctx, r.Observed, r.Client, stsResource, cr.GetNamespace(), cr.GetName())
	// 恢复期间布局可能已经缩小但 informer 尚未观察到。不能用旧副本数修复
	// 缺件、重新创建已退役的 Pod；有未完成意图时使用实时工作负载。
	if journalFound && journal.Stage != "Retained" {
		sts, e = r.Client.Resource(stsResource).Namespace(cr.GetNamespace()).Get(ctx, cr.GetName(), metav1.GetOptions{})
	}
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
		var journal retirement
		if found, err := decodeStatus(live, "retirement", &journal); err != nil {
			return err
		} else if found {
			return fmt.Errorf("recorded workload is missing; explicit identity recovery required")
		}
		if len(ids) != 3 {
			return fmt.Errorf("missing StatefulSet with non-initial layout; explicit recovery required")
		}
		if e = r.ensure(ctx, cr, 3, ids); e != nil {
			return e
		}
		return Pending{"bootstrap three voters"}
	}
	// 如果没有登记控制者，或者控制者不是当前这个 CR，就拒绝修改，避免接管别人的StatefulSet。statefulset的owner和CR的UID需要匹配
	owner := metav1.GetControllerOf(sts)
	if owner == nil || owner.UID != cr.GetUID() {
		return fmt.Errorf("foreign StatefulSet")
	}

	count64, _, e := unstructured.NestedInt64(sts.Object, "spec", "replicas")
	if e != nil || count64 < 3 || count64 > 9 {
		return fmt.Errorf("invalid current Pod count")
	}
	count := int(count64)
	// 先记录卷实例，后续退役/复用不能只依赖 PVC 名字或可复制的标签。
	if e = r.observeStorage(ctx, live, ids); e != nil {
		return e
	}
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
	// 收集每一个pod的实际状态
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
	// 只发布已观测到的事实，不按 spec 预告新成员。沿用本轮 Pod 与 Leader 视图。
	if r.PublishEndpoints {
		if err := r.publishEndpoints(ctx, live, ids, count, ready, view, journal.MemberID); err != nil {
			return err
		}
	}
	// 已落盘的退役意图优先于新 spec；重启或目标反向变化不能跳过旧操作。
	if handled, err := r.resumeRetirement(ctx, live, ids, view, session); handled || err != nil {
		return err
	}
	// 兼容升级前 Remove 已提交但布局尚未收尾的现场，同样补写意图再收卷位。
	if len(ids) > 3 {
		for _, retired := range view.Retired {
			if retired == ids[len(ids)-1] {
				return r.startRetirement(ctx, live, sts, Step{ID: retired, Ordinal: len(ids) - 1}, ids)
			}
		}
	}
	// 这个函数会根据当前的目标状态和当前集群的实际状态返回一个具体的动作
	// 这是具体的链路： Add 生效 → Ensure 将 count 改为 4 → 等 Pod Ready、追平 → Promote → 确认晋升 → 处理第五个。
	step, e := Plan(want, count, ids, view, ready, exists)
	if e != nil {
		return e
	}
	if step.Kind == Remove || step.Kind == Ensure && step.Count < count {
		return r.startRetirement(ctx, live, sts, step, ids)
	}
	switch step.Kind {
	case Save:
		if e = r.save(ctx, cr, step.IDs); e != nil {
			return e
		}
	case Ensure:
		// 确认在集群内部已经配置更改了（因为confChange的原因需要集群内部大部分的节点ok，leader才会更新自己的进度），这里才会去真实的创建
		if e = r.ensure(ctx, cr, step.Count, step.IDs); e != nil {
			return e
		}
	case Add, Promote:
		// Add 加 learner，Promote 晋升为 voter；Remove 必须走持久化退役流程。
		// 本分支不提交 StatefulSet 副本数变化，也不直接创建 Pod。
		// 缓存用于规划；会改变投票权的动作不能仅依赖可能滞后的 Pod Ready。
		if r.Observed != nil && step.Kind == Promote {
			first, end := step.Ordinal, step.Ordinal+1
			// 检查所有的pod的状态以及statefulset的状态是否合理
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
			// 加 learner 前先确认新进程具备启动条件，避免成员已经提交却无法启动。
			// ids 已包含本轮预分配的新身份，因此 len(ids) 覆盖新 Pod 的证书材料；
			// certificates 读取引用的 Secret，校验证书/私钥、信任链、有效期、SAN
			if e = r.certificates(ctx, cr, len(ids)); e != nil {
				return e
			}
			// 先将新增所需要的资源创建出来，有pod、service、pvc、pv等
			// 提前读取公共配置并尝试生成这套身份布局，暴露配置/布局错误。
			// count 仍是当前允许的 Pod 数，ids 可以比它多一个待加入的身份。
			// PrepareLayout 只返回期望对象，不写 Kubernetes；此处丢弃对象，因为
			// learner 提交后，下一轮 Ensure 会重新准备并核验，再真正提交资源。
			if _, e = r.Writer.PrepareLayout(ctx, cr, count, ids); e != nil {
				return e
			}
			// 在 ConfChange 前核对将被复用的卷身份。不同 CR 的保留卷不能接管；
			// 同一 CR 的旧卷会使用新 member-ID 数据目录，不覆盖旧数据。
			// PVC 名称按 StatefulSet 的 data 卷模板和 Pod ordinal 派生，例如
			// data-threshold-3。Ordinal 是 Pod 序号，不是不可复用的 Raft ID。
			pvc, e := r.Client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(cr.GetNamespace()).Get(ctx, fmt.Sprintf("data-%s-%d", cr.GetName(), step.Ordinal), metav1.GetOptions{})
			// PVC 尚不存在是允许的，后续由 StatefulSet 控制器创建；权限或网络
			// 等其他查询错误不能被当作“不存在”，否则会绕过卷身份检查。
			if e != nil && !apierrors.IsNotFound(e) {
				return e
			}
			// 已有卷必须没有正在删除，并带当前 CR 的 UID 标签；不能仅凭同名
			// 就复用，因为删掉 CR 再创建同名 CR，其 UID 和集群身份已经不同。
			if e == nil && (pvc.GetDeletionTimestamp() != nil || pvc.GetLabels()["threshold.io/cluster-uid"] != string(cr.GetUID())) {
				return fmt.Errorf("new member PVC belongs to another identity or is deleting")
			}
			bindings := map[string]volumeIdentity{}
			if _, err := decodeStatus(live, "volumes", &bindings); err != nil {
				return err
			}
			if binding, recorded := bindings[strconv.Itoa(step.Ordinal)]; recorded {
				if e != nil {
					return fmt.Errorf("recorded new-member PVC disappeared")
				}
				pv, _, _ := unstructured.NestedString(pvc.Object, "spec", "volumeName")
				if string(pvc.GetUID()) != binding.UID || binding.VolumeName != "" && pv != binding.VolumeName {
					return fmt.Errorf("recorded new-member PVC UID/PV changed")
				}
			}
		}
		// 前面的查询可能耗时，提交 RPC 前再核对 CR 的 UID、generation 和
		// 删除状态，拒绝已知过期的计划。检查与 RPC 并非原子事务，检查后
		// 仍可能发生变化；后续靠重新观察实际状态继续收敛，而不是承诺无竞争。
		if _, e = r.guard(ctx, cr); e != nil {
			return e
		}
		endpoint := ""
		if step.Kind == Add {
			// 只有首次加入需要提供 peer 通信地址。地址来自稳定的 Pod/Headless
			// Service DNS，不依赖易变的 Pod IP；7001 是 Raft peer 端口，不是
			// gRPC 管理端口。此时 Pod 可以尚不存在，地址是即将使用的部署约定。
			endpoint = fmt.Sprintf("%s-%d.%s-peer:7001", cr.GetName(), step.Ordinal, cr.GetName())
		}
		// 给同一个“集群 + 成员 + 动作”生成稳定请求 ID，用于控制面的幂等 receipt。
		// SHA256 在这里用于确定性标识，不是认证或加密；认证由 TLS/管理员 Token 提供。
		// 不加入 generation：用户更新 CR 或 RPC 响应丢失后，同一动作重试仍用
		// 原请求 ID。退役后重新扩容使用新成员 ID，不会命中旧身份的加入记录。
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%s", cr.GetUID(), step.ID, step.Kind)))
		// 真正的成员变更入口：已发现的 Leader 会话通过 gRPC ChangeMember 提交
		// 到网关控制面，由服务端执行 Raft ConfChange，并重新核验相应条件。
		// RPC 成功不代表 Pod 已创建或追平；本轮结束返回 Pending，下一轮读取
		// 已提交成员视图决定是否增加 Pod/继续等待。RPC 出错也不能一概认为未
		// 提交（可能只是响应丢失），后续重试仍先观察真实成员状态再规划动作。
		if e = session.Change(ctx, fmt.Sprintf("operator-%x", digest), step.Kind, step.ID, endpoint, step.ExpectedConfVersion); e != nil {
			return e
		}
	case Stable:
		return r.ensure(ctx, cr, count, ids)
	}
	return Pending{step.Kind}
}
