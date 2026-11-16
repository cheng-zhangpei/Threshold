package contract

import (
	"bytes"
	"io"
	"os"
	"reflect"
	"testing"

	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
)

// 校验版本库中的最小权限声明；不声称已在真实 API Server 上验证授权。
func TestOperatorRBACContract(t *testing.T) {
	raw, err := os.ReadFile("../../config/rbac/operator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	decoder := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	objects := map[string]*unstructured.Unstructured{}
	for {
		var obj unstructured.Unstructured
		err := decoder.Decode(&obj)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if obj.GetNamespace() != "threshold-system" || obj.GetName() != "threshold-operator" {
			t.Fatal("unscoped identity")
		}
		if objects[obj.GetKind()] != nil {
			t.Fatal("duplicate RBAC object")
		}
		objects[obj.GetKind()] = &obj
	}
	if len(objects) != 3 || objects["Role"] == nil || objects["RoleBinding"] == nil || objects["ServiceAccount"] == nil {
		t.Fatal("unexpected RBAC resources")
	}
	var sa core.ServiceAccount
	var role rbac.Role
	var binding rbac.RoleBinding
	for kind, dst := range map[string]any{"Role": &role, "RoleBinding": &binding, "ServiceAccount": &sa} {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objects[kind].Object, dst); err != nil {
			t.Fatal(err)
		}
	}
	if sa.AutomountServiceAccountToken == nil || !*sa.AutomountServiceAccountToken {
		t.Fatal("Operator lacks mounted identity")
	}
	expected := map[string][]string{"threshold.io/thresholdclusters": {"get", "list", "watch"}, "threshold.io/thresholdclusters/status": {"patch"}, "/secrets": {"get"}, "/pods": {"get", "list", "watch"}, "/configmaps": {"get", "list", "watch", "create", "patch"}, "/services": {"get", "list", "watch", "create", "patch"}, "apps/statefulsets": {"get", "list", "watch", "create", "patch"}, "/persistentvolumeclaims": {"get", "list", "watch"}}
	seen := map[string]bool{}
	for _, rule := range role.Rules {
		if len(rule.APIGroups) != 1 || len(rule.NonResourceURLs) != 0 || len(rule.ResourceNames) != 0 {
			t.Fatal("unexpected rule scope")
		}
		for _, resource := range rule.Resources {
			key := rule.APIGroups[0] + "/" + resource
			if seen[key] || !reflect.DeepEqual(rule.Verbs, expected[key]) {
				t.Fatal("unexpected permission", key)
			}
			seen[key] = true
		}
	}
	if len(seen) != len(expected) {
		t.Fatal("missing permissions")
	}
	if !reflect.DeepEqual(binding.RoleRef, rbac.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: role.Name}) || !reflect.DeepEqual(binding.Subjects, []rbac.Subject{{Kind: "ServiceAccount", Name: sa.Name, Namespace: sa.Namespace}}) {
		t.Fatal("binding mismatch")
	}
}
