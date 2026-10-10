package resources

import (
	"os"
	"testing"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"
)

// 使用实际交付声明检查引用一致和三节点派生；不把假 UID 当作可提交给集群的值。
func TestDemoInputContract(t *testing.T) {
	raw, err := os.ReadFile("../../config/demo/thresholdcluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := yaml.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	cr := &unstructured.Unstructured{Object: object}
	if cr.GetUID() != "" || cr.GetNamespace() != "threshold-system" {
		t.Fatal("unexpected persisted identity")
	}
	// API Server 持久化后才分配 UID；纯函数测试用模拟 UID。
	cr.SetUID("demo-test-uid")
	raw, err = os.ReadFile("../../config/demo/bootstrap-configmap.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cm core.ConfigMap
	if err := yaml.UnmarshalStrict(raw, &cm); err != nil {
		t.Fatal(err)
	}
	objects, generated := generated(t, cr, &cm)
	if len(objects) != 4 || len(generated.Data) != 4 {
		t.Fatal("three-node bootstrap missing")
	}
	// 核对给部署环境的公开挂载约定；这里只验证声明，不声称 kubelet 已落实权限。
	var sts apps.StatefulSet
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objects[3].Desired.Object, &sts); err != nil {
		t.Fatal(err)
	}
	pod := sts.Spec.Template.Spec
	sc := pod.SecurityContext
	if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 10001 || sc.RunAsGroup == nil || *sc.RunAsGroup != 10001 || sc.FSGroup == nil || *sc.FSGroup != 10001 {
		t.Fatal("documented UID/GID/fsGroup mismatch")
	}
	c := pod.Containers[0]
	if c.WorkingDir != "/var/lib/threshold" {
		t.Fatal("relative certificate paths have wrong base")
	}
	mounts := map[string]core.VolumeMount{}
	for _, m := range c.VolumeMounts {
		mounts[m.Name] = m
	}
	if mounts["certs"].MountPath != "/var/lib/threshold/data/certs" || mounts["certs"].SubPathExpr != "$(POD_NAME)" || !mounts["certs"].ReadOnly || mounts["ca"].MountPath != "/var/lib/threshold/data/ca" || !mounts["ca"].ReadOnly {
		t.Fatal("documented certificate mount mismatch")
	}
	for _, v := range pod.Volumes {
		if v.Name == "certs" || v.Name == "ca" {
			if v.Secret == nil || v.Secret.SecretName != "threshold-tls" || v.Secret.DefaultMode == nil || *v.Secret.DefaultMode != 0440 {
				t.Fatal("documented Secret/mode mismatch")
			}
		}
		if v.Name == "certs" && len(v.Secret.Items) != 15 {
			t.Fatal("per-node projection count changed")
		}
	}
	for _, env := range c.Env[1:] {
		if env.ValueFrom.SecretKeyRef.Name != "threshold-credentials" {
			t.Fatal("documented credential Secret mismatch")
		}
	}
	cfg, err := parseBootstrap(cm.Data["server.yaml"])
	if err != nil {
		t.Fatal(err)
	}
	security, _ := section(cfg, "security_runtime")
	upstream, _ := section(security, "upstream")
	apps, ok := upstream["apps"].([]any)
	if !ok || len(apps) != 1 {
		t.Fatal("demo app missing")
	}
	app := apps[0].(map[string]any)
	if _, exists := app["subnet"]; exists {
		t.Fatal("demo grants a broad subnet")
	}
	backends := app["backends"].([]any)
	if len(backends) != 1 || backends[0] != "threshold-demo-backend.threshold-system.svc.cluster.local:8080" {
		t.Fatal("controlled service target changed")
	}
	clusterSecurity, _ := section(security, "cluster_security")
	if clusterSecurity["mode"] != "strict" {
		t.Fatal("demo weakened consensus gate")
	}
	for _, sectionName := range []string{"grpc", "direct_connect"} {
		part, _ := section(cfg, sectionName)
		dynamic, _ := section(part, "dynamic_key")
		if dynamic["enabled"] != true {
			t.Fatal("dynamic authentication disabled")
		}
	}
}
