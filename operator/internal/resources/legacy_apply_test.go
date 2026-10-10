package resources

import (
	"context"
	"encoding/json"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLegacySelfConflict(t *testing.T) {
	makeObject := func(manager string, operation metav1.ManagedFieldsOperationType) *unstructured.Unstructured {
		p := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet"}}
		p.SetUID("original-uid")
		p.SetResourceVersion("42")
		p.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: manager, Operation: operation, APIVersion: "apps/v1", FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:replicas":{},"f:template":{"f:spec":{"f:containers":{"k:{\"name\":\"server\"}":{"f:image":{}}}}}}}`)}}})
		return p
	}
	conflict := func(manager, field string) error {
		return &apierrors.StatusError{ErrStatus: metav1.Status{Reason: metav1.StatusReasonConflict, Code: 409, Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{{Type: metav1.CauseTypeFieldManagerConflict, Field: field, Message: fmt.Sprintf("conflict with %q using apps/v1", manager)}}}}}
	}
	for _, field := range []string{".spec.replicas", `.spec.template.spec.containers[name="server"].image`} {
		if !legacySelfConflict(makeObject(fieldManager, metav1.ManagedFieldsOperationUpdate), conflict(fieldManager, field)) {
			t.Fatalf("own legacy field must migrate: %s", field)
		}
	}
	own := makeObject(fieldManager, metav1.ManagedFieldsOperationUpdate)
	for name, err := range map[string]error{"foreign": conflict("administrator", ".spec.replicas"), "unowned": conflict(fieldManager, ".spec.serviceName"), "rv": apierrors.NewConflict(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, "threshold", fmt.Errorf("resourceVersion changed"))} {
		if legacySelfConflict(own, err) {
			t.Fatalf("unsafe migration: %s", name)
		}
	}
	if legacySelfConflict(makeObject(fieldManager, metav1.ManagedFieldsOperationApply), conflict(fieldManager, ".spec.replicas")) {
		t.Fatal("Apply is not legacy Update")
	}
	shared := makeObject("administrator", metav1.ManagedFieldsOperationUpdate)
	own.SetManagedFields(append(own.GetManagedFields(), shared.GetManagedFields()...))
	if legacySelfConflict(own, conflict(fieldManager, ".spec.replicas")) {
		t.Fatal("shared external ownership must stop")
	}
	p := makeObject(fieldManager, metav1.ManagedFieldsOperationUpdate)
	p.SetResourceVersion("")
	if legacySelfConflict(p, conflict(fieldManager, ".spec.replicas")) {
		t.Fatal("no optimistic concurrency")
	}
}

// client-go fake 丢弃 PatchOptions，故必须在 HTTP 边界验证：普通请求不
// Force，自身历史字段才允许一次 Force，UID/RV 不能在重试时丢失。
func TestEnsureWireLegacyMigration(t *testing.T) {
	for _, manager := range []string{fieldManager, "external-admin"} {
		t.Run(manager, func(t *testing.T) {
			cr := testCluster()
			desired := built(t, cr)
			objects := map[string]*unstructured.Unstructured{}
			for _, item := range desired {
				obj := item.Desired.DeepCopy()
				obj.SetUID("child-uid")
				obj.SetResourceVersion("42")
				if obj.GetKind() == "StatefulSet" {
					obj.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: manager, Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "apps/v1", FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:replicas":{}}}`)}}})
				}
				objects[obj.GetName()] = obj
			}
			stsAttempts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
				if strings.Contains(r.URL.Path, "/thresholdclusters/") {
					json.NewEncoder(w).Encode(cr.Object)
					return
				}
				obj := objects[name]
				if obj == nil || strings.Contains(r.URL.Path, "/persistentvolumeclaims/") {
					w.WriteHeader(404)
					json.NewEncoder(w).Encode(metav1.Status{Reason: metav1.StatusReasonNotFound, Code: 404})
					return
				}
				if r.Method == http.MethodPatch && obj.GetKind() == "StatefulSet" {
					stsAttempts++
					force := r.URL.Query().Get("force") == "true"
					if stsAttempts == 1 {
						if force {
							t.Error("first request must not Force")
						}
						w.WriteHeader(409)
						json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: "Failure", Reason: metav1.StatusReasonConflict, Code: 409, Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{{Type: metav1.CauseTypeFieldManagerConflict, Field: ".spec.replicas", Message: fmt.Sprintf("conflict with %q using apps/v1", manager)}}}})
						return
					}
					if !force || manager != fieldManager {
						t.Error("unexpected migration Force")
					}
					var patch unstructured.Unstructured
					json.NewDecoder(r.Body).Decode(&patch.Object)
					if patch.GetUID() != obj.GetUID() || patch.GetResourceVersion() != obj.GetResourceVersion() {
						t.Error("migration lost UID/RV")
					}
				}
				json.NewEncoder(w).Encode(obj.Object)
			}))
			defer server.Close()
			client, e := dynamic.NewForConfig(&rest.Config{Host: server.URL})
			if e != nil {
				t.Fatal(e)
			}
			e = NewWriter(client).Ensure(context.Background(), cr, desired)
			if manager == fieldManager {
				if e != nil || stsAttempts != 2 {
					t.Fatalf("self migration failed: attempts=%d err=%v", stsAttempts, e)
				}
			} else if e == nil || stsAttempts != 1 {
				t.Fatalf("external conflict must stop: attempts=%d err=%v", stsAttempts, e)
			}
		})
	}
}
