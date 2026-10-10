package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"Threshold/operator/internal/resources"
	"Threshold/pkg/config"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	kyaml "k8s.io/apimachinery/pkg/util/yaml"
)

// TestDeliveryBundle 使用实际交付目录，而不是另外编造一组测试配置。
// 显式设置 THRESHOLD_DELIVERY_ROOT 执行；不访问 API，不读取真实集群凭据。
func TestDeliveryBundle(t *testing.T) {
	root := os.Getenv("THRESHOLD_DELIVERY_ROOT")
	if root == "" {
		t.Skip("set THRESHOLD_DELIVERY_ROOT to validate an unpacked delivery")
	}
	objects := map[string]*unstructured.Unstructured{}
	files, err := filepath.Glob(filepath.Join(root, "manifests", "*.yaml"))
	if err != nil || len(files) != 9 {
		t.Fatalf("manifest inventory: %d %v", len(files), err)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		decoder := kyaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
		for {
			var body json.RawMessage
			if err := decoder.Decode(&body); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			if len(body) == 0 || string(body) == "null" {
				continue
			}
			if filepath.Base(path) == "08-runtime-app.example.yaml" {
				var patch map[string]any
				if err := json.Unmarshal(body, &patch); err != nil {
					t.Fatal(err)
				}
				if _, ok := patch["spec"]; !ok {
					t.Fatal("App patch has no spec")
				}
				continue
			}
			obj, _, err := unstructured.UnstructuredJSONScheme.Decode(body, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			u := obj.(*unstructured.Unstructured)
			if u.GetKind() == "" || u.GetName() == "" {
				t.Fatal("missing object identity")
			}
			objects[filepath.Base(path)+"/"+u.GetKind()] = u
		}
	}
	bootstrap := objects["05-operator-bootstrap.yaml/Deployment"]
	managed := objects["07-operator-managed.yaml/Deployment"]
	for _, d := range []*unstructured.Unstructured{bootstrap, managed} {
		if d == nil {
			t.Fatal("missing operator Deployment")
		}
		replicas, _, _ := unstructured.NestedInt64(d.Object, "spec", "replicas")
		if replicas != 1 {
			t.Fatal("Operator must stay single-instance")
		}
		containers, _, _ := unstructured.NestedSlice(d.Object, "spec", "template", "spec", "containers")
		c := containers[0].(map[string]any)
		if c["image"] != "chengzhangpei/threshold-operator@sha256:a6c4c2076dead5a76ee7707eea9773ef4856770fef132fd9914f31a50f618da2" {
			t.Fatal("unexpected Operator digest")
		}
		args := fmt.Sprint(c["args"])
		if d == bootstrap {
			if bytes.Contains([]byte(args), []byte("-membership")) || bytes.Contains([]byte(args), []byte("-runtime-credentials")) {
				t.Fatal("bootstrap Token dependency")
			}
		} else if !bytes.Contains([]byte(args), []byte("-membership")) || !bytes.Contains([]byte(args), []byte("-runtime-credentials")) {
			t.Fatal("managed mode incomplete")
		}
	}
	cr := objects["06-thresholdcluster.yaml/ThresholdCluster"]
	cr.SetUID("delivery-test-only-uid")
	image, _, _ := unstructured.NestedString(cr.Object, "spec", "image")
	if image != "chengzhangpei/threshold-server@sha256:5a700359e04fde693b3f3e98674e9add9cab0ea0287025cd05356be1538a20d8" {
		t.Fatal("unexpected Server digest")
	}
	var source core.ConfigMap
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objects["03-bootstrap-configmap.yaml/ConfigMap"].Object, &source); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{3, 5, 7, 9} {
		ids := make([]uint64, count)
		for i := range ids {
			ids[i] = uint64(i + 1)
		}
		objs, err := resources.BuildBootstrapLayout(cr, &source, count, ids)
		if err != nil {
			t.Fatal(err)
		}
		var generated core.ConfigMap
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objs[0].Desired.Object, &generated); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < count; i++ {
			cfg, err := config.ParseServerConfig([]byte(generated.Data[fmt.Sprintf("threshold-%d.yaml", i)]))
			if err != nil {
				t.Fatalf("actual Server parser: %v", err)
			}
			if cfg.Distributed.Raft.ID != ids[i] || cfg.Distributed.Raft.AllowLoopbackPlaintext || cfg.Distributed.Raft.Join != (i >= 3) {
				t.Fatal("Raft identity/trust boundary")
			}
			if cfg.GRPC.ListenAddr != "0.0.0.0:50051" || cfg.DirectConnect.ListenAddr != "0.0.0.0:8443" {
				t.Fatal("listener layout")
			}
		}
	}
}
