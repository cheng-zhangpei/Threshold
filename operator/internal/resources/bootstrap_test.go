package resources

import (
	"context"
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	kruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func bootstrapInput() *core.ConfigMap {
	return &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "bootstrap", Namespace: "demo"}, Data: map[string]string{
		"server.yaml":       "grpc:\n  rate_limit: 321\n  dynamic_key:\n    enabled: false\ndirect_connect:\n  max_conns: 123\n  dynamic_key:\n    enabled: true\n    rotation_seconds: 120\nsecurity_runtime:\n  enabled: true\n  cluster_security:\n    mode: relaxed\n  upstream:\n    apps:\n      - id: demo\n        backends: ['10.0.0.10:8080']\nportrait:\n  enable: false\ncustom_extension:\n  preserve: yes\n",
		"router_rules.yaml": "rules: []\n",
	}}
}

func generated(t *testing.T, cr *unstructured.Unstructured, source *core.ConfigMap) ([]Object, *core.ConfigMap) {
	t.Helper()
	objs, err := BuildWithBootstrap(cr, source)
	if err != nil {
		t.Fatal(err)
	}
	var cm core.ConfigMap
	if err := kruntime.DefaultUnstructuredConverter.FromUnstructured(objs[0].Desired.Object, &cm); err != nil {
		t.Fatal(err)
	}
	return objs, &cm
}

func TestBootstrapIdentityAndPreservation(t *testing.T) {
	cr, source := testCluster(), bootstrapInput()
	beforeCR, beforeSource := cr.DeepCopy(), source.DeepCopy()
	objs, cm := generated(t, cr, source)
	if len(objs) != 4 || cm.Name != "threshold-config" || metav1.GetControllerOf(cm).UID != cr.GetUID() {
		t.Fatal("generated ownership/layout")
	}
	if !reflect.DeepEqual(cr, beforeCR) || !reflect.DeepEqual(source, beforeSource) {
		t.Fatal("mutated input")
	}
	for i := 0; i < 3; i++ {
		cfg, err := parseBootstrap(cm.Data[fmt.Sprintf("threshold-%d.yaml", i)])
		if err != nil {
			t.Fatal(err)
		}
		original, _ := parseBootstrap(source.Data["server.yaml"])
		for _, key := range []string{"security_runtime", "custom_extension"} {
			if !reflect.DeepEqual(cfg[key], original[key]) {
				t.Fatalf("lost %s", key)
			}
		}
		dist, _ := section(cfg, "distributed")
		raft, _ := section(dist, "raft")
		if dist["node_id"] != fmt.Sprintf("threshold-%d", i) || raft["id"] != i+1 || raft["group_id"] != "threshold-test-cluster-uid" || raft["join"] != false || raft["allow_loopback_plaintext"] != false {
			t.Fatal("node/raft identity")
		}
		peers, ok := raft["peers"].(map[any]any)
		if !ok || len(peers) != 3 {
			t.Fatal("peer count")
		}
		for id := 1; id <= 3; id++ {
			if peers[id] != fmt.Sprintf("threshold-%d.threshold-peer:7001", id-1) {
				t.Fatal("peer DNS")
			}
		}
		grpc, _ := section(cfg, "grpc")
		dynamic, _ := section(grpc, "dynamic_key")
		direct, _ := section(cfg, "direct_connect")
		dd, _ := section(direct, "dynamic_key")
		if grpc["rate_limit"] != 321 || dynamic["enabled"] != false || direct["max_conns"] != 123 || dd["rotation_seconds"] != 120 {
			t.Fatal("lost auth/budgets")
		}
		if dynamic["master_secret_env"] != "THRESHOLD_MASTER_SECRET" || raft["secret_env"] != "THRESHOLD_RAFT_SECRET" || direct["listen_addr"] != "0.0.0.0:8443" {
			t.Fatal("mount/secret binding")
		}
	}
	vols, _, _ := unstructured.NestedSlice(objs[3].Desired.Object, "spec", "template", "spec", "volumes")
	found := false
	for _, v := range vols {
		m := v.(map[string]any)
		if ref, ok := m["configMap"].(map[string]any); ok && ref["name"] == cm.Name {
			found = true
		}
	}
	if !found {
		t.Fatal("Pod does not reference generated config")
	}
	newer := cr.DeepCopy()
	newer.SetUID("new-incarnation")
	_, other := generated(t, newer, source)
	if other.Data["threshold-0.yaml"] == cm.Data["threshold-0.yaml"] {
		t.Fatal("group identity reused")
	}
}

// Operator 只派生节点/证书/存储身份，不能吞掉公共配置中的 Agent 插件策略。
// 已运行集群的策略更新仍走网关控制面；这里不声称修改 ConfigMap 会自动热加载。
func TestBootstrapPreservesAgentPluginPolicies(t *testing.T) {
	cr, source := testCluster(), bootstrapInput()
	source.Data["server.yaml"] = strings.Replace(source.Data["server.yaml"], "security_runtime:\n  enabled: true\n", `security_runtime:
  enabled: true
  semantic_parsers:
    enabled: true
    identity:
      enabled: true
      bindings:
        - device_uuid: device-a
          app_id: demo
          tenant_id: tenant-a
          subject_id: agent-a
          subject_kind: agent
          allowed_peers: [tools]
          allowed_actions: ['tools/call:search']
    parsers:
      - name: tools
        kind: mcp_tools_json
        app_id: demo
        path_prefix: /mcp
        peer_id: tools
        direction: request
        profile: guard
      - name: tools-output
        kind: mcp_tools_json
        app_id: demo
        path_prefix: /mcp
        peer_id: tools
        direction: response
        profile: guard
    profiles:
      - name: guard
        filters:
          - name: content-patterns
            args:
              deny_patterns: ['do-not-forward']
`, 1)
	_, cm := generated(t, cr, source)
	original, err := parseBootstrap(source.Data["server.yaml"])
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		node, err := parseBootstrap(cm.Data[fmt.Sprintf("threshold-%d.yaml", i)])
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(node["security_runtime"], original["security_runtime"]) {
			t.Fatal("Agent policy changed while generating node configuration")
		}
	}
}

func TestBootstrapRejectsAmbiguousInputs(t *testing.T) {
	cases := map[string]string{"duplicate": "x: 1\nx: 2\n", "multiple": "{}\n---\n{}\n", "scalar": "hello\n", "wrong-section": "grpc: false\n", "disabled-runtime": "security_runtime:\n  enabled: false\n", "disabled-router": "router:\n  enabled: false\n", "disabled-ingress": "direct_connect:\n  enabled: false\n", "oversize": strings.Repeat(" ", maxBootstrapBytes+1)}
	for name, base := range cases {
		t.Run(name, func(t *testing.T) {
			s := bootstrapInput()
			s.Data["server.yaml"] = base
			if _, err := BuildWithBootstrap(testCluster(), s); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
	for _, change := range []func(*core.ConfigMap){func(s *core.ConfigMap) { s.Namespace = "other" }, func(s *core.ConfigMap) { delete(s.Data, "router_rules.yaml") }, func(s *core.ConfigMap) { s.Data["router_rules.yaml"] = "[1,2]" }} {
		s := bootstrapInput()
		change(s)
		if _, err := BuildWithBootstrap(testCluster(), s); err == nil {
			t.Fatal("accepted bad source")
		}
	}
	cr := testCluster()
	_ = unstructured.SetNestedField(cr.Object, "threshold-config", "spec", "configMapName")
	s := bootstrapInput()
	s.Name = "threshold-config"
	if _, err := BuildWithBootstrap(cr, s); err == nil {
		t.Fatal("self reference accepted")
	}
}

func TestPrepareAndEnsureGeneratedConfiguration(t *testing.T) {
	cr, s := testCluster(), bootstrapInput()
	raw, err := kruntime.DefaultUnstructuredConverter.ToUnstructured(s)
	if err != nil {
		t.Fatal(err)
	}
	input := &unstructured.Unstructured{Object: raw}
	input.SetAPIVersion("v1")
	input.SetKind("ConfigMap")
	client := fakeAPI(t, cr, input)
	w := NewWriter(client)
	ctx := context.Background()
	objs, err := w.Prepare(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := w.Ensure(ctx, cr, objs); err != nil {
			t.Fatal(err)
		}
	}
	old := objs[0].Desired.DeepCopy()
	_ = unstructured.SetNestedField(input.Object, "direct_connect:\n  max_conns: 999\n", "data", "server.yaml")
	if _, err := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}).Namespace("demo").Update(ctx, input, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	updated, err := w.Prepare(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(updated[0].Desired.Object["data"], old.Object["data"]) {
		t.Fatal("template update not observed")
	}
	if err := w.Ensure(ctx, cr, updated); err != nil {
		t.Fatal(err)
	}
	old.Object["immutable"] = true
	if err := checkImmutable(old, updated[0].Desired); err == nil {
		t.Fatal("immutable config overwritten")
	}
	for _, a := range client.Actions() {
		if a.GetResource().Resource == "secrets" {
			t.Fatal("read secrets")
		}
	}
}

// 显式开启时，把本次生成结果交给主项目真正的配置解析器，而不是复制其结构做自检。
// 子进程只读临时 YAML，不启动 Server，不连接集群，不读取证书或密钥。
func TestBootstrapActualServerParser(t *testing.T) {
	if os.Getenv("THRESHOLD_OPERATOR_CONFIG_E2E") != "1" {
		t.Skip("opt-in root Server parser integration")
	}
	// 同时检查实际交给用户的示例；避免测试夹具正确、示例却无法被主程序解析。
	rawSample, err := os.ReadFile("../../config/samples/bootstrap-configmap.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var sample core.ConfigMap
	if err := yaml.Unmarshal(rawSample, &sample); err != nil {
		t.Fatal(err)
	}
	sample.Name, sample.Namespace = "bootstrap", "demo"
	rawDemo, err := os.ReadFile("../../config/demo/bootstrap-configmap.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var demo core.ConfigMap
	if err := yaml.Unmarshal(rawDemo, &demo); err != nil {
		t.Fatal(err)
	}
	demo.Name, demo.Namespace = "bootstrap", "demo"
	for name, source := range map[string]*core.ConfigMap{"custom": bootstrapInput(), "sample": &sample, "demo": &demo} {
		t.Run(name, func(t *testing.T) {
			_, cm := generated(t, testCluster(), source)
			dir := t.TempDir()
			args := []string{"run", "./scripts/operator_bootstrap_validate.go"}
			for i := 0; i < 3; i++ {
				name := filepath.Join(dir, fmt.Sprintf("node-%d.yaml", i))
				if err := os.WriteFile(name, []byte(cm.Data[fmt.Sprintf("threshold-%d.yaml", i)]), 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, name)
			}
			goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
			if runtime.GOOS == "windows" {
				goBin += ".exe"
			}
			cmd := exec.Command(goBin, args...)
			cmd.Dir = filepath.Clean("../../..")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("Server parser: %v\n%s", err, output)
			}
			t.Log(string(output))
		})
	}
}
