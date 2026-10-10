package resources

import (
	"gopkg.in/yaml.v3"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"strings"
	"testing"
)

func TestStagedBootstrapMemberIdentityAndDataIsolation(t *testing.T) {
	cr := testCluster()
	cr.Object["spec"].(map[string]any)["replicas"] = int64(5)
	objects, e := BuildBootstrapLayout(cr, bootstrapInput(), 4, []uint64{1, 2, 3, 6, 7})
	if e != nil {
		t.Fatal(e)
	}
	var cm core.ConfigMap
	if e = runtime.DefaultUnstructuredConverter.FromUnstructured(objects[0].Desired.Object, &cm); e != nil {
		t.Fatal(e)
	}
	var cfg map[string]any
	if e = yaml.Unmarshal([]byte(cm.Data["threshold-3.yaml"]), &cfg); e != nil {
		t.Fatal(e)
	}
	d := cfg["distributed"].(map[string]any)
	r := d["raft"].(map[string]any)
	if r["id"] != 6 || r["join"] != true || d["data_dir"] != "./data/members/6/raft" || !strings.Contains(cm.Data["threshold-4.yaml"], "members/7") {
		t.Fatal("new identity reused old state", cfg)
	}
	if _, e = Build(cr); e == nil {
		t.Fatal("legacy Writer bypassed coordinator")
	}
	if _, e = BuildBootstrapLayout(cr, bootstrapInput(), 3, []uint64{1, 2, 3, 4, 5}); e == nil {
		t.Fatal("bulk layout accepted")
	}
}
