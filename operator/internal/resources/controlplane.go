package resources

import (
	"Threshold/operator/internal/observation"
	"context"
	"encoding/json"
	"fmt"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"strings"
)

// 控制面只协调自己的 Deployment 和 ClusterIP；不碰成员布局、管理员 Token 或 PVC。
// 未配置时不创建；撤回声明后仅停掉有本 CR 归属的既有 Deployment。
func (w *Writer) ReconcileControlPlane(ctx context.Context, cr *unstructured.Unstructured) error {
	spec, found, e := unstructured.NestedMap(cr.Object, "spec", "controlPlane")
	if e != nil {
		return e
	}
	if !found {
		dep, e := observation.Read(ctx, w.Observed, w.client, observation.Deployments, cr.GetNamespace(), cr.GetName()+"-control")
		if apierrors.IsNotFound(e) {
			return nil
		}
		if e != nil {
			return e
		}
		owner := metav1.GetControllerOf(dep)
		if owner == nil || owner.UID != cr.GetUID() || dep.GetLabels()["app.kubernetes.io/name"] != "threshold-controlplane" {
			return nil
		}
		// 撤回时不删除 Service，也不接管其他字段；保留 DNS，停止全部服务端进程。
		return w.stopControlPlane(ctx, cr, dep)
	}
	objs, e := controlObjects(cr, spec)
	if e != nil {
		return e
	}
	if err := w.Ensure(ctx, cr, objs); err != nil {
		return err
	}
	// Create 和 Apply 的字段所有权可能不同。仅从 Apply 列表省略 9444
	// 不足以撤销最初 Create 的端口；显式清理已确认属于本控制面的管理端口。
	if enabled, _, _ := unstructured.NestedBool(spec, "management"); !enabled {
		return w.removeAdminPort(ctx, cr)
	}
	return nil
}

func (w *Writer) removeAdminPort(ctx context.Context, cr *unstructured.Unstructured) error {
	name := cr.GetName() + "-control"
	svc, err := observation.Read(ctx, w.Observed, w.client, observation.Services, cr.GetNamespace(), name)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	owner := metav1.GetControllerOf(svc)
	if owner == nil || owner.UID != cr.GetUID() {
		return fmt.Errorf("foreign control Service")
	}
	ports, _, err := unstructured.NestedSlice(svc.Object, "spec", "ports")
	if err != nil {
		return err
	}
	for i, v := range ports {
		p, _ := v.(map[string]any)
		if p["name"] != "management" || p["port"] != int64(9444) {
			continue
		}
		ops := []map[string]any{
			{"op": "test", "path": "/metadata/uid", "value": svc.GetUID()},
			{"op": "test", "path": "/metadata/resourceVersion", "value": svc.GetResourceVersion()},
			{"op": "remove", "path": fmt.Sprintf("/spec/ports/%d", i)},
		}
		data, err := json.Marshal(ops)
		if err != nil {
			return err
		}
		_, err = w.client.Resource(observation.Services).Namespace(cr.GetNamespace()).Patch(ctx, name, types.JSONPatchType, data, metav1.PatchOptions{FieldManager: fieldManager})
		return err
	}
	return nil
}

func controlObjects(cr *unstructured.Unstructured, raw map[string]any) ([]Object, error) {
	var opt struct {
		Image      string `json:"image"`
		Secret     string `json:"tlsSecretName"`
		Enabled    *bool  `json:"enabled"`
		Management bool   `json:"management"`
		Observe    bool   `json:"observeLoad"`
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &opt); err != nil {
		return nil, err
	}
	name, ns := cr.GetName(), cr.GetNamespace()
	if cr.GetUID() == "" || len(name) > 50 || len(validation.IsDNS1035Label(name)) != 0 || len(validation.IsDNS1123Subdomain(opt.Secret)) != 0 || opt.Image == "" || strings.ContainsAny(opt.Image, " \r\t\n") {
		return nil, fmt.Errorf("invalid controlPlane name, image or TLS Secret")
	}
	base := name + "-control"
	labels := map[string]string{"app.kubernetes.io/name": "threshold-controlplane", "threshold.io/cluster": name}
	yes, no := true, false
	meta := metav1.ObjectMeta{Name: base, Namespace: ns, Labels: labels, OwnerReferences: []metav1.OwnerReference{{APIVersion: cr.GetAPIVersion(), Kind: cr.GetKind(), Name: name, UID: cr.GetUID(), Controller: &yes, BlockOwnerDeletion: &no}}}
	replicas := int32(1)
	if opt.Enabled != nil && !*opt.Enabled {
		replicas = 0
	}
	args := []string{"-namespace", ns, "-cluster", name, "-listen", ":9443", "-cert", "/tls/tls.crt", "-key", "/tls/tls.key", "-client-ca", "/tls/ca.crt"}
	keys := []string{"tls.crt", "tls.key", "ca.crt"}
	port := func(n string, p int32) core.ServicePort {
		return core.ServicePort{Name: n, Port: p, Protocol: core.ProtocolTCP, TargetPort: intstr.FromInt32(p)}
	}
	ports := []core.ServicePort{port("discovery", 9443)}
	if opt.Management || opt.Observe {
		args = append(args, "-member-peers", "-gateway-name", name+"-client."+ns+".svc.cluster.local", "-gateway-ca", "/tls/gateway-ca.crt")
		keys = append(keys, "gateway-ca.crt")
	}
	if opt.Observe {
		args = append(args, "-observe-load")
	}
	if opt.Management {
		args = append(args, "-admin-listen", ":9444", "-admin-ca", "/tls/admin-ca.crt")
		keys = append(keys, "admin-ca.crt")
		ports = append(ports, port("management", 9444))
	}
	var items []core.KeyToPath
	for _, k := range keys {
		items = append(items, core.KeyToPath{Key: k, Path: k})
	}
	mode, uid := int32(0440), int64(10001)
	svc := &core.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: meta, Spec: core.ServiceSpec{Type: core.ServiceTypeClusterIP, Selector: labels, Ports: ports}}
	// 只读身份由安装者预建。端点变更来自 Watch，绝不把实时成员列表固化到 Pod 模板。
	dep := &apps.Deployment{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, ObjectMeta: meta, Spec: apps.DeploymentSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: labels}, Strategy: apps.DeploymentStrategy{Type: apps.RecreateDeploymentStrategyType}, Template: core.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: core.PodSpec{
		ServiceAccountName: name + "-discovery", SecurityContext: &core.PodSecurityContext{RunAsNonRoot: &yes, RunAsUser: &uid, FSGroup: &uid, SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault}},
		Containers: []core.Container{{Name: "controlplane", Image: opt.Image, ImagePullPolicy: core.PullIfNotPresent, Args: args,
			SecurityContext: &core.SecurityContext{AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes, Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}}},
			ReadinessProbe:  &core.Probe{ProbeHandler: core.ProbeHandler{TCPSocket: &core.TCPSocketAction{Port: intstr.FromInt32(9443)}}},
			VolumeMounts:    []core.VolumeMount{{Name: "tls", MountPath: "/tls", ReadOnly: true}}}},
		Volumes: []core.Volume{{Name: "tls", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: opt.Secret, Items: items, DefaultMode: &mode}}}},
	}}}}
	result := []Object{{Resource: observation.Services}, {Resource: observation.Deployments}}
	for i, obj := range []runtime.Object{svc, dep} {
		data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return nil, err
		}
		delete(data, "status")
		unstructured.RemoveNestedField(data, "metadata", "creationTimestamp")
		unstructured.RemoveNestedField(data, "spec", "template", "metadata", "creationTimestamp")
		result[i].Desired = &unstructured.Unstructured{Object: data}
	}
	return result, nil
}
func (w *Writer) stopControlPlane(ctx context.Context, cr, dep *unstructured.Unstructured) error {
	n, ok, err := unstructured.NestedInt64(dep.Object, "spec", "replicas")
	if err != nil || ok && n == 0 {
		return err
	}
	parent, err := w.client.Resource(cr.GroupVersionKind().GroupVersion().WithResource("thresholdclusters")).Namespace(cr.GetNamespace()).Get(ctx, cr.GetName(), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if parent.GetUID() != cr.GetUID() || parent.GetGeneration() != cr.GetGeneration() || parent.GetDeletionTimestamp() != nil {
		return fmt.Errorf("stale controlPlane removal")
	}
	data, err := json.Marshal(map[string]any{"metadata": map[string]any{"uid": dep.GetUID(), "resourceVersion": dep.GetResourceVersion()}, "spec": map[string]any{"replicas": 0}})
	if err != nil {
		return err
	}
	_, err = w.client.Resource(observation.Deployments).Namespace(cr.GetNamespace()).Patch(ctx, dep.GetName(), types.MergePatchType, data, metav1.PatchOptions{FieldManager: fieldManager})
	return err
}
