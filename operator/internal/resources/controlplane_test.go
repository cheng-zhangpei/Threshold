package resources

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"reflect"
	"testing"
)

func TestIndependentControlPlane(t *testing.T) {
	cr := testCluster()
	spec := map[string]any{"image": "cp:1", "tlsSecretName": "cp-tls"}
	for _, admin := range []bool{false, true} {
		spec["management"] = admin
		objs, err := controlObjects(cr, spec)
		if err != nil {
			t.Fatal(err)
		}
		ports, _, _ := unstructured.NestedSlice(objs[0].Desired.Object, "spec", "ports")
		if (len(ports) == 2) != admin {
			t.Fatal(ports)
		}
		dep := objs[1].Desired
		if dep.GetOwnerReferences()[0].UID != cr.GetUID() {
			t.Fatal("owner")
		}
		args, _, _ := unstructured.NestedSlice(dep.Object, "spec", "template", "spec", "containers")
		flags := args[0].(map[string]any)["args"].([]any)
		found := false
		for _, flag := range flags {
			if flag == "-admin-listen" {
				found = true
			}
			if flag == "-peers" {
				t.Fatal("static peers")
			}
		}
		if found != admin {
			t.Fatal(flags)
		}
		cr.Object["status"] = map[string]any{"membership": map[string]any{"ids": []any{"1", "2", "3", "4", "5"}}}
		again, err := controlObjects(cr, spec)
		if err != nil || !reflect.DeepEqual(again, objs) {
			t.Fatal("membership changed template")
		}
	}
}
