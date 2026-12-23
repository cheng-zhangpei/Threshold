package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"

	"Threshold/operator/internal/observation"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

var claimResource = schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}

type volumeIdentity struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	VolumeName string `json:"volumeName"`
}

// retirement 是 API Server 中的 write-ahead intent，不是内存中的下一步命令。
// 一旦持久化，即使 spec 反向变化，也先完成这一成员的退役，再按新目标分配新身份。
// 当前策略始终保留 PVC；记录 UID/PV 用于拒绝同名替换，不在失败恢复中猜测删卷。
type retirement struct {
	OperationID    string         `json:"operationID"`
	ClusterUID     string         `json:"clusterUID"`
	StatefulSetUID string         `json:"statefulSetUID"`
	MemberID       string         `json:"memberID"`
	Ordinal        int            `json:"ordinal"`
	IdentityLayout []string       `json:"identityLayout"`
	Volume         volumeIdentity `json:"volume"`
	Stage          string         `json:"stage"`
	TransferTarget string         `json:"transferTarget"`
	Generation     int64          `json:"generation"`
}

func decodeStatus(cr *unstructured.Unstructured, field string, dst any) (bool, error) {
	value, found, err := unstructured.NestedFieldCopy(cr.Object, "status", "membership", field)
	if err != nil || !found {
		return found, err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return true, err
	}
	return true, json.Unmarshal(raw, dst)
}

// 每次检查点都携带当前 CR 的 UID/resourceVersion；写失败不得继续副作用。
func (r *Reconciler) checkpoint(ctx context.Context, cr *unstructured.Unstructured, field string, value any) error {
	now, err := r.guard(ctx, cr)
	if err != nil {
		return err
	}
	return r.patchMembership(ctx, now, map[string]any{field: value})
}

// 多个相关字段在同一次 status CAS 中提交。使用计算这些字段时读到的对象版本。
func (r *Reconciler) patchMembership(ctx context.Context, now *unstructured.Unstructured, fields map[string]any) error {
	raw, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"uid": string(now.GetUID()), "resourceVersion": now.GetResourceVersion()},
		"status":   map[string]any{"membership": fields},
	})
	if err != nil {
		return err
	}
	_, err = r.Client.Resource(crResource).Namespace(now.GetNamespace()).Patch(ctx, now.GetName(), types.MergePatchType, raw, metav1.PatchOptions{}, "status")
	return err
}

// 普通观察可走缓存；首次发现的卷实例写入 status，此后不接受仅名字相同的替换。
// 保留卷也继续记录，下一次扩容前必须仍是同一 UID/PV。
func (r *Reconciler) observeStorage(ctx context.Context, cr *unstructured.Unstructured, ids []uint64) error {
	bindings := map[string]volumeIdentity{}
	if _, err := decodeStatus(cr, "volumes", &bindings); err != nil {
		return err
	}
	changed := false
	for i := range ids {
		slot := strconv.Itoa(i)
		name := fmt.Sprintf("data-%s-%d", cr.GetName(), i)
		pvc, err := observation.Read(ctx, r.Observed, r.Client, claimResource, cr.GetNamespace(), name)
		old, recorded := bindings[slot]
		if apierrors.IsNotFound(err) {
			if recorded {
				return fmt.Errorf("recorded PVC %s is absent; explicit storage recovery required", name)
			}
			continue
		}
		if err != nil {
			return err
		}
		volume, _, _ := unstructured.NestedString(pvc.Object, "spec", "volumeName")
		if pvc.GetUID() == "" || pvc.GetDeletionTimestamp() != nil || pvc.GetLabels()["threshold.io/cluster-uid"] != string(cr.GetUID()) {
			return fmt.Errorf("PVC %s identity unavailable or deleting", name)
		}
		if recorded && (old.Name != name || old.UID != string(pvc.GetUID()) || old.VolumeName != "" && old.VolumeName != volume) {
			return fmt.Errorf("PVC %s instance changed; refusing same-name adoption", name)
		}
		if !recorded || old.VolumeName == "" && volume != "" {
			bindings[slot] = volumeIdentity{Name: name, UID: string(pvc.GetUID()), VolumeName: volume}
			changed = true
		}
	}
	if changed {
		if err := r.checkpoint(ctx, cr, "volumes", bindings); err != nil {
			return err
		}
		return Pending{"storage identities checkpointed"}
	}
	return nil
}

func (r *Reconciler) startRetirement(ctx context.Context, cr, sts *unstructured.Unstructured, step Step, ids []uint64) error {
	bindings := map[string]volumeIdentity{}
	if _, err := decodeStatus(cr, "volumes", &bindings); err != nil {
		return err
	}
	volume, ok := bindings[strconv.Itoa(step.Ordinal)]
	if !ok || volume.UID == "" {
		// learner 可能已经加入，但 Pod/PVC 还从未创建。记录“尚无卷”，
		// 恢复时也必须仍不存在，不能把之后出现的同名卷悄悄接管。
		count, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
		name := fmt.Sprintf("data-%s-%d", cr.GetName(), step.Ordinal)
		_, err := r.Client.Resource(claimResource).Namespace(cr.GetNamespace()).Get(ctx, name, metav1.GetOptions{})
		if count > int64(step.Ordinal) || !apierrors.IsNotFound(err) {
			return fmt.Errorf("retirement requires persisted PVC UID")
		}
		volume = volumeIdentity{Name: name}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/retire", cr.GetUID(), step.ID)))
	op := retirement{OperationID: fmt.Sprintf("retire-%x", sum), ClusterUID: string(cr.GetUID()),
		StatefulSetUID: string(sts.GetUID()), MemberID: strconv.FormatUint(step.ID, 10),
		Ordinal: step.Ordinal, Volume: volume, Stage: "Prepared", Generation: cr.GetGeneration()}
	for _, id := range ids {
		op.IdentityLayout = append(op.IdentityLayout, strconv.FormatUint(id, 10))
	}
	if err := r.checkpoint(ctx, cr, "retirement", op); err != nil {
		return err
	}
	return Pending{"retirement intent persisted"}
}

func (r *Reconciler) retirementStage(ctx context.Context, cr *unstructured.Unstructured, op *retirement, stage string) error {
	op.Stage = stage
	if err := r.checkpoint(ctx, cr, "retirement", op); err != nil {
		return err
	}
	return Pending{"retirement " + stage}
}

// resumeRetirement 优先于新目标的 Plan。阶段只是恢复检查点，每个动作仍重新验证
// 实际成员、Pod、STS 和 PVC；响应丢失时不能把“没写检查点”当成“没执行”。
func (r *Reconciler) resumeRetirement(ctx context.Context, cr *unstructured.Unstructured, ids []uint64, view View, session Session) (bool, error) {
	var op retirement
	found, err := decodeStatus(cr, "retirement", &op)
	if err != nil || !found || op.Stage == "Retained" {
		return false, err
	}
	if op.ClusterUID != string(cr.GetUID()) || op.Ordinal < 3 || op.Ordinal != len(op.IdentityLayout)-1 || op.Ordinal > 8 {
		return true, fmt.Errorf("invalid retirement intent identity")
	}
	id, err := strconv.ParseUint(op.MemberID, 10, 64)
	if err != nil || id == 0 || op.IdentityLayout[op.Ordinal] != op.MemberID {
		return true, fmt.Errorf("invalid retirement member")
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/retire", cr.GetUID(), id)))
	if op.OperationID != fmt.Sprintf("retire-%x", sum) || op.StatefulSetUID == "" || op.Volume.Name != fmt.Sprintf("data-%s-%d", cr.GetName(), op.Ordinal) {
		return true, fmt.Errorf("invalid retirement operation or volume identity")
	}
	bindings := map[string]volumeIdentity{}
	if _, err := decodeStatus(cr, "volumes", &bindings); err != nil {
		return true, err
	}
	if binding, recorded := bindings[strconv.Itoa(op.Ordinal)]; recorded {
		// PVC 可在 intent 落盘后才首次绑定 PV。只允许同 UID 从未绑定到
		// 已绑定的单向补全，先更新检查点；已记录 PV 的替换仍然拒绝。
		if binding.Name == op.Volume.Name && binding.UID == op.Volume.UID && op.Volume.VolumeName == "" && binding.VolumeName != "" {
			op.Volume = binding
			if err := r.checkpoint(ctx, cr, "retirement", op); err != nil {
				return true, err
			}
			return true, Pending{"retirement initial PV binding checkpointed"}
		}
		if binding != op.Volume {
			return true, fmt.Errorf("retirement PVC binding differs from intent")
		}
	} else if op.Volume.UID != "" {
		return true, fmt.Errorf("retirement PVC binding missing")
	}
	// 只允许原布局或已经收掉最高序号的布局；不接管外部手工调整后的身份。
	if len(ids) != len(op.IdentityLayout) && !(op.Stage == "PodStopped" && len(ids) == op.Ordinal) {
		return true, fmt.Errorf("retirement identity layout changed")
	}
	for i, current := range ids {
		if strconv.FormatUint(current, 10) != op.IdentityLayout[i] {
			return true, fmt.Errorf("retirement member mapping changed")
		}
	}
	pvc, err := r.Client.Resource(claimResource).Namespace(cr.GetNamespace()).Get(ctx, op.Volume.Name, metav1.GetOptions{})
	if op.Volume.UID == "" {
		if !apierrors.IsNotFound(err) {
			return true, fmt.Errorf("unexpected PVC appeared during unmaterialized retirement")
		}
	} else if err != nil {
		return true, fmt.Errorf("retained PVC unavailable: %w", err)
	} else {
		volume, _, _ := unstructured.NestedString(pvc.Object, "spec", "volumeName")
		if string(pvc.GetUID()) != op.Volume.UID || pvc.GetLabels()["threshold.io/cluster-uid"] != op.ClusterUID ||
			pvc.GetDeletionTimestamp() != nil || volume != op.Volume.VolumeName {
			return true, fmt.Errorf("retained PVC UID/PV changed; refusing recovery on a replacement")
		}
	}
	sts, err := r.Client.Resource(stsResource).Namespace(cr.GetNamespace()).Get(ctx, cr.GetName(), metav1.GetOptions{})
	if err != nil {
		return true, err
	}
	owner := metav1.GetControllerOf(sts)
	if string(sts.GetUID()) != op.StatefulSetUID || owner == nil || string(owner.UID) != op.ClusterUID {
		return true, fmt.Errorf("retirement StatefulSet instance changed")
	}
	var member *Member
	for i := range view.Members {
		managed := false
		for _, current := range ids {
			managed = managed || current == view.Members[i].ID
		}
		if !managed {
			return true, fmt.Errorf("unmanaged member appeared during retirement")
		}
		if view.Members[i].ID == id {
			member = &view.Members[i]
		}
	}
	if member == nil {
		retired := false
		for _, retiredID := range view.Retired {
			retired = retired || retiredID == id
		}
		if !retired {
			return true, fmt.Errorf("member absent without retirement receipt")
		}
	}
	switch op.Stage {
	case "Prepared", "Transferring":
		if member == nil {
			return true, r.retirementStage(ctx, cr, &op, "MemberRemoved")
		}
		target := uint64(0)
		// 使用实时 Pod 检查，不能仅凭缓存 Ready 移除健康成员或选转移目标。
		for i := 0; i < op.Ordinal; i++ {
			pod, err := r.Client.Resource(podResource).Namespace(cr.GetNamespace()).Get(ctx, fmt.Sprintf("%s-%d", cr.GetName(), i), metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				return true, Pending{"retained Pod absent"}
			}
			if err != nil {
				return true, err
			}
			owner := metav1.GetControllerOf(pod)
			if owner == nil || owner.UID != sts.GetUID() || !observation.PodReady(pod) {
				return true, Pending{"retained Pod not Ready"}
			}
			for _, candidate := range view.Members {
				if candidate.ID == ids[i] && !candidate.Learner && candidate.Match >= view.Commit && target == 0 {
					target = candidate.ID
				}
			}
		}
		if view.Leader == 0 {
			return true, Pending{"Leader unknown"}
		}
		if view.Leader == id {
			if target == 0 {
				return true, Pending{"no caught-up retained voter for transfer"}
			}
			if op.Stage != "Transferring" || op.TransferTarget != strconv.FormatUint(target, 10) {
				op.TransferTarget = strconv.FormatUint(target, 10)
				return true, r.retirementStage(ctx, cr, &op, "Transferring")
			}
			if _, err := r.guard(ctx, cr); err != nil {
				return true, err
			}
			if err := session.Transfer(ctx, id, target, view.ConfVersion); err != nil {
				return true, err
			}
			return true, Pending{"leader transfer requested; awaiting new Leader"}
		}
		// 已重新发现保留的 Leader，才请求 Remove。稳定 request ID 兼容旧回执。
		leaderRetained := false
		for i := 0; i < op.Ordinal; i++ {
			leaderRetained = leaderRetained || ids[i] == view.Leader
		}
		if !leaderRetained {
			return true, fmt.Errorf("Leader is outside retained layout")
		}
		if _, err := r.guard(ctx, cr); err != nil {
			return true, err
		}
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%s", cr.GetUID(), id, Remove)))
		if err := session.Change(ctx, fmt.Sprintf("operator-%x", digest), Remove, id, "", view.ConfVersion); err != nil {
			return true, err
		}
		return true, Pending{"remove submitted; awaiting committed member absence"}
	case "MemberRemoved":
		if member != nil {
			return true, fmt.Errorf("retired member reappeared")
		}
		count, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
		if count == int64(op.Ordinal+1) {
			if err := r.ensure(ctx, cr, op.Ordinal, ids); err != nil {
				return true, err
			}
			return true, Pending{"retirement workload shrink submitted"}
		}
		if count != int64(op.Ordinal) {
			return true, fmt.Errorf("unexpected retirement replica count")
		}
		pod, err := r.Client.Resource(podResource).Namespace(cr.GetNamespace()).Get(ctx, fmt.Sprintf("%s-%d", cr.GetName(), op.Ordinal), metav1.GetOptions{})
		if err == nil && pod != nil {
			return true, Pending{"waiting for retiring Pod termination"}
		}
		if !apierrors.IsNotFound(err) {
			return true, err
		}
		return true, r.retirementStage(ctx, cr, &op, "PodStopped")
	case "PodStopped":
		if member != nil {
			return true, fmt.Errorf("retired member reappeared")
		}
		count, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
		if count != int64(op.Ordinal) {
			return true, fmt.Errorf("retiring slot recreated before checkpoint completion")
		}
		_, err := r.Client.Resource(podResource).Namespace(cr.GetNamespace()).Get(ctx, fmt.Sprintf("%s-%d", cr.GetName(), op.Ordinal), metav1.GetOptions{})
		if !apierrors.IsNotFound(err) {
			if err == nil {
				return true, Pending{"retiring Pod still exists"}
			}
			return true, err
		}
		if len(ids) > op.Ordinal {
			if err := r.save(ctx, cr, ids[:op.Ordinal]); err != nil {
				return true, err
			}
			return true, Pending{"retired mapping released"}
		}
		return true, r.retirementStage(ctx, cr, &op, "Retained")
	default:
		return true, fmt.Errorf("unknown retirement checkpoint %q", op.Stage)
	}
}
