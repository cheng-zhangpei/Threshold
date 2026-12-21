package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
)

func testCluster() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "threshold.io/v1alpha1", "kind": "ThresholdCluster",
		"metadata": map[string]any{"name": "threshold", "namespace": "demo", "uid": "test-cluster-uid", "generation": int64(1)},
		"spec":     map[string]any{"image": "example/server:v1", "replicas": int64(3), "configMapName": "bootstrap", "tlsSecretName": "tls", "credentialsSecretName": "credentials", "storage": map[string]any{"size": "2Gi", "storageClassName": "standard"}},
	}}
}

func built(t *testing.T, cr *unstructured.Unstructured) []Object {
	t.Helper()
	objects, err := Build(cr)
	if err != nil {
		t.Fatal(err)
	}
	return objects
}

func TestBuildIsolationAndPodContract(t *testing.T) {
	cr := testCluster()
	original := cr.DeepCopy()
	objects := built(t, cr)
	if len(objects) != 3 {
		t.Fatal("want two Services and one StatefulSet")
	}
	if !reflect.DeepEqual(original.Object, cr.Object) {
		t.Fatal("builder mutated input")
	}
	for _, obj := range objects {
		owner := metav1.GetControllerOf(obj.Desired)
		if owner == nil || owner.UID != cr.GetUID() || obj.Desired.GetNamespace() != "demo" {
			t.Fatal("incorrect ownership/scope")
		}
	}
	var peer, service core.Service
	var sts apps.StatefulSet
	for i, dst := range []any{&peer, &service, &sts} {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objects[i].Desired.Object, dst); err != nil {
			t.Fatal(err)
		}
	}
	if peer.Spec.ClusterIP != "None" || !peer.Spec.PublishNotReadyAddresses || len(peer.Spec.Ports) != 1 || peer.Spec.Ports[0].Port != 7001 {
		t.Fatal("peer bootstrap DNS contract")
	}
	if service.Spec.Type != core.ServiceTypeNodePort || len(service.Spec.Ports) != 2 || service.Spec.Ports[0].Port != 50051 || service.Spec.Ports[1].Port != 8443 {
		t.Fatal("business ports contract")
	}
	if !reflect.DeepEqual(peer.Spec.Selector, sts.Spec.Selector.MatchLabels) || !reflect.DeepEqual(service.Spec.Selector, sts.Spec.Template.Labels) {
		t.Fatal("selector mismatch")
	}
	if *sts.Spec.Replicas != 3 || sts.Spec.PodManagementPolicy != apps.ParallelPodManagement || sts.Spec.UpdateStrategy.Type != apps.OnDeleteStatefulSetStrategyType {
		t.Fatal("unsafe startup/rollout")
	}
	if len(sts.Spec.VolumeClaimTemplates) != 1 || sts.Spec.VolumeClaimTemplates[0].Name != "data" || sts.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted != apps.RetainPersistentVolumeClaimRetentionPolicyType {
		t.Fatal("PVC identity/retention")
	}
	pod := sts.Spec.Template.Spec
	container := pod.Containers[0]
	if *pod.SecurityContext.RunAsUser != 10001 || *pod.SecurityContext.FSGroup != 10001 || *pod.AutomountServiceAccountToken || !*container.SecurityContext.ReadOnlyRootFilesystem || *container.SecurityContext.AllowPrivilegeEscalation {
		t.Fatal("container privilege contract")
	}
	if !reflect.DeepEqual(container.Args, []string{"-config", "/etc/threshold/$(POD_NAME).yaml"}) || container.Env[0].ValueFrom.FieldRef.FieldPath != "metadata.name" {
		t.Fatal("per-Pod config selection")
	}
	for _, env := range container.Env[1:] {
		if env.Value != "" || env.ValueFrom.SecretKeyRef.Name != "credentials" {
			t.Fatal("credentials not Secret references")
		}
	}
	if container.ReadinessProbe.HTTPGet.Path != "/health/ready" || container.LivenessProbe.HTTPGet.Path != "/health/live" {
		t.Fatal("probe semantics")
	}
	var certs, config bool
	for _, mount := range container.VolumeMounts {
		if mount.Name == "certs" {
			certs = mount.ReadOnly && mount.SubPathExpr == "$(POD_NAME)"
		}
		if mount.Name == "config" {
			config = mount.ReadOnly
		}
	}
	if !certs || !config {
		t.Fatal("read-only/per-Pod mount missing")
	}
	other := testCluster()
	other.SetName("other")
	otherObjects := built(t, other)
	if reflect.DeepEqual(objects[0].Desired.GetLabels(), otherObjects[0].Desired.GetLabels()) {
		t.Fatal("two clusters share selector")
	}
}

func TestInvalidSpecsAndStorageClassDistinction(t *testing.T) {
	for _, mutation := range []func(*unstructured.Unstructured){
		func(c *unstructured.Unstructured) { c.SetUID("") },
		func(c *unstructured.Unstructured) { c.SetName("bad.name") },
		func(c *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(c.Object, int64(5), "spec", "replicas")
		},
		func(c *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(c.Object, int64(0), "spec", "replicas")
		},
		func(c *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(c.Object, "other/secret", "spec", "tlsSecretName")
		},
		func(c *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(c.Object, "0Gi", "spec", "storage", "size")
		},
		func(c *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(c.Object, "bad image", "spec", "image")
		},
	} {
		cr := testCluster()
		mutation(cr)
		if _, err := Build(cr); err == nil {
			t.Fatal("invalid cluster accepted")
		}
	}
	cr := testCluster()
	unstructured.RemoveNestedField(cr.Object, "spec", "replicas")
	unstructured.RemoveNestedField(cr.Object, "spec", "storage", "storageClassName")
	obj := built(t, cr)[2].Desired
	var sts apps.StatefulSet
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &sts)
	if sts.Spec.VolumeClaimTemplates[0].Spec.StorageClassName != nil {
		t.Fatal("omitted storage class must use default")
	}
	_ = unstructured.SetNestedField(cr.Object, "", "spec", "storage", "storageClassName")
	obj = built(t, cr)[2].Desired
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &sts)
	if sts.Spec.VolumeClaimTemplates[0].Spec.StorageClassName == nil || *sts.Spec.VolumeClaimTemplates[0].Spec.StorageClassName != "" {
		t.Fatal("empty storage class lost")
	}
}

// Fake client-go does not implement real SSA field ownership/defaulting. This
// reactor verifies our request contract and merges fields for local flow tests.
// Live API Server admission and SSA conflict behavior remain a separate test.
func fakeAPI(t *testing.T, cr *unstructured.Unstructured, extra ...runtime.Object) *fake.FakeDynamicClient {
	t.Helper()
	objects := append([]runtime.Object{cr}, extra...)
	client := fake.NewSimpleDynamicClient(runtime.NewScheme(), objects...)
	client.PrependReactor("patch", "*", func(action ktesting.Action) (bool, runtime.Object, error) {
		a := action.(ktesting.PatchAction)
		// This client-go fake drops PatchOptions; the wire test checks them.
		if a.GetPatchType() != types.ApplyPatchType {
			t.Error("unsafe apply request")
		}
		current, err := client.Tracker().Get(a.GetResource(), a.GetNamespace(), a.GetName())
		if err != nil {
			return true, nil, err
		}
		obj := current.(*unstructured.Unstructured).DeepCopy()
		var patch map[string]any
		if err := json.Unmarshal(a.GetPatch(), &patch); err != nil {
			return true, nil, err
		}
		// API-assigned fields are intentionally absent in our desired object.
		merge(obj.Object, patch)
		if err := client.Tracker().Update(a.GetResource(), obj, a.GetNamespace()); err != nil {
			return true, nil, err
		}
		return true, obj, nil
	})
	return client
}

func TestEnsureWireApplyOptionsAndPreconditions(t *testing.T) {
	cr := testCluster()
	desired := built(t, cr)
	children := map[string]*unstructured.Unstructured{}
	for _, item := range desired {
		obj := item.Desired.DeepCopy()
		obj.SetUID("child-uid")
		obj.SetResourceVersion("7")
		if obj.GetKind() == "StatefulSet" {
			claims, _, _ := unstructured.NestedSlice(obj.Object, "spec", "volumeClaimTemplates")
			claim := claims[0].(map[string]any)
			unstructured.SetNestedField(claim, "Filesystem", "spec", "volumeMode")
			unstructured.SetNestedField(claim, "Pending", "status", "phase")
			unstructured.SetNestedSlice(obj.Object, claims, "spec", "volumeClaimTemplates")
		}
		children[obj.GetName()] = obj
	}
	var patches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/thresholdclusters/") {
			_ = json.NewEncoder(w).Encode(cr.Object)
			return
		}
		obj := children[name]
		if strings.Contains(r.URL.Path, "/persistentvolumeclaims/") || obj == nil {
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: "Failure", Reason: metav1.StatusReasonNotFound, Code: 404})
			return
		}
		if r.Method == http.MethodPatch {
			patches.Add(1)
			if r.URL.Query().Get("fieldManager") != fieldManager || r.URL.Query().Get("force") == "true" || r.Header.Get("Content-Type") != string(types.ApplyPatchType) {
				t.Error("unsafe wire apply options")
			}
			var patch unstructured.Unstructured
			if err := json.NewDecoder(r.Body).Decode(&patch.Object); err != nil {
				t.Error(err)
			}
			if patch.GetUID() != "child-uid" || patch.GetResourceVersion() != "7" {
				t.Error("missing optimistic concurrency preconditions")
			}
			if obj.GetKind() == "StatefulSet" {
				have, _, _ := unstructured.NestedSlice(obj.Object, "spec", "volumeClaimTemplates")
				want, _, _ := unstructured.NestedSlice(patch.Object, "spec", "volumeClaimTemplates")
				if !reflect.DeepEqual(have, want) {
					t.Error("apply rewrote server-defaulted immutable volume templates")
				}
			}
			if name == "threshold-client" {
				if _, exists, _ := unstructured.NestedFieldNoCopy(patch.Object, "spec", "clusterIP"); exists {
					t.Error("apply should not claim API-assigned ClusterIP")
				}
				ports, _, _ := unstructured.NestedSlice(patch.Object, "spec", "ports")
				for _, port := range ports {
					if _, exists := port.(map[string]any)["nodePort"]; exists {
						t.Error("apply should not claim API-assigned NodePort")
					}
				}
			}
		} else if r.Method != http.MethodGet {
			t.Errorf("unexpected method: %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode(obj.Object)
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := NewWriter(client).Ensure(context.Background(), cr, desired); err != nil {
		t.Fatal(err)
	}
	if patches.Load() != 3 {
		t.Fatalf("patch requests=%d, want 3", patches.Load())
	}
}

func merge(dst, src map[string]any) {
	for k, v := range src {
		m, ok := v.(map[string]any)
		if ok {
			existing, _ := dst[k].(map[string]any)
			if existing == nil {
				existing = map[string]any{}
				dst[k] = existing
			}
			merge(existing, m)
		} else {
			dst[k] = v
		}
	}
}

func mutating(actions []ktesting.Action) int {
	n := 0
	for _, a := range actions {
		if a.GetVerb() == "create" || a.GetVerb() == "patch" || a.GetVerb() == "delete" || a.GetVerb() == "update" {
			n++
		}
	}
	return n
}

func TestEnsureCreateRepeatAndImageChange(t *testing.T) {
	cr := testCluster()
	client := fakeAPI(t, cr)
	writer := NewWriter(client)
	ctx := context.Background()
	desired := built(t, cr)
	if err := writer.Ensure(ctx, cr, desired); err != nil {
		t.Fatal(err)
	}
	if mutating(client.Actions()) != 3 {
		t.Fatal("first pass did not create exactly three objects")
	}
	if err := writer.Ensure(ctx, cr, desired); err != nil {
		t.Fatal(err)
	}
	current, err := client.Resource(desired[2].Resource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var sts apps.StatefulSet
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &sts); err != nil {
		t.Fatal(err)
	}
	if sts.Spec.Template.Spec.Containers[0].Image != "example/server:v1" {
		t.Fatal("repeat changed image")
	}
	cr.SetGeneration(2)
	_ = unstructured.SetNestedField(cr.Object, "example/server:v2", "spec", "image")
	parentResource := schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}
	if err := client.Tracker().Update(parentResource, cr, "demo"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Ensure(ctx, cr, built(t, cr)); err != nil {
		t.Fatal(err)
	}
	current, _ = client.Resource(desired[2].Resource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(current.Object, &sts); err != nil {
		t.Fatal(err)
	}
	if sts.Spec.Template.Spec.Containers[0].Image != "example/server:v2" || sts.Spec.UpdateStrategy.Type != apps.OnDeleteStatefulSetStrategyType {
		t.Fatal("image update/rollout contract")
	}
	for _, a := range client.Actions() {
		if a.GetVerb() == "delete" {
			t.Fatal("unexpected resource/Pod deletion")
		}
	}
}

func TestEnsureRefusesForeignAndStaleIdentity(t *testing.T) {
	for _, scenario := range []string{"foreign", "stale-parent", "deleting-parent", "old-pvc", "replacement-pvc", "missing-recorded-pvc", "resize", "pod-count"} {
		t.Run(scenario, func(t *testing.T) {
			cr := testCluster()
			live := cr.DeepCopy()
			desired := built(t, cr)
			var extra []runtime.Object
			switch scenario {
			case "foreign":
				obj := desired[1].Desired.DeepCopy()
				obj.SetOwnerReferences(nil)
				extra = append(extra, obj)
			case "stale-parent":
				live.SetUID("new-incarnation")
			case "deleting-parent":
				now := metav1.Now()
				live.SetDeletionTimestamp(&now)
			case "old-pvc":
				extra = append(extra, &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": map[string]any{"name": "data-threshold-0", "namespace": "demo", "labels": map[string]any{"threshold.io/cluster-uid": "old-incarnation"}}}})
			case "replacement-pvc", "missing-recorded-pvc":
				_ = unstructured.SetNestedMap(live.Object, map[string]any{"name": "data-threshold-0", "uid": "original-pvc", "volumeName": "pv-0"}, "status", "membership", "volumes", "0")
				if scenario == "replacement-pvc" {
					extra = append(extra, &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": map[string]any{"name": "data-threshold-0", "namespace": "demo", "uid": "replacement-pvc", "labels": map[string]any{"threshold.io/cluster-uid": string(cr.GetUID())}}, "spec": map[string]any{"volumeName": "pv-0"}}})
				}
			case "resize":
				old := desired[2].Desired.DeepCopy()
				extra = append(extra, old)
				_ = unstructured.SetNestedField(cr.Object, "3Gi", "spec", "storage", "size")
				desired = built(t, cr)
			case "pod-count":
				old := desired[2].Desired.DeepCopy()
				_ = unstructured.SetNestedField(old.Object, int64(5), "spec", "replicas")
				extra = append(extra, old)
			}
			client := fakeAPI(t, live, extra...)
			if err := NewWriter(client).Ensure(context.Background(), cr, desired); err == nil {
				t.Fatal("unsafe operation accepted")
			}
			if mutating(client.Actions()) != 0 {
				t.Fatal("preflight failure caused partial writes")
			}
		})
	}
}

func TestEnsureConflictAndPartialFailureRecovery(t *testing.T) {
	cr := testCluster()
	client := fakeAPI(t, cr)
	writer := NewWriter(client)
	desired := built(t, cr)
	ctx := context.Background()
	failed := false
	client.PrependReactor("create", "services", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.(ktesting.CreateAction).GetObject().(metav1.Object).GetName() == "threshold-client" && !failed {
			failed = true
			return true, nil, apierrors.NewServiceUnavailable("temporary create failure")
		}
		return false, nil, nil
	})
	if err := writer.Ensure(ctx, cr, desired); err == nil {
		t.Fatal("partial failure hidden")
	}
	if err := writer.Ensure(ctx, cr, desired); err != nil {
		t.Fatal(err)
	}
	client.PrependReactor("patch", "statefulsets", func(a ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, a.(ktesting.PatchAction).GetName(), nil)
	})
	if err := writer.Ensure(ctx, cr, desired); !apierrors.IsConflict(err) {
		t.Fatal("apply conflict was hidden or forced")
	}
}
