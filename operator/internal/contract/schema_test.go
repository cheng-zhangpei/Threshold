// Package contract checks the checked-in API contract without accessing a cluster.
// These tests deliberately do not claim to replace API Server CRD admission.
package contract

import (
	"os"
	"regexp"
	"testing"

	"sigs.k8s.io/yaml"
)

type schema struct {
	Type       string            `json:"type"`
	Pattern    string            `json:"pattern"`
	Required   []string          `json:"required"`
	Enum       []any             `json:"enum"`
	Default    any               `json:"default"`
	Properties map[string]schema `json:"properties"`
}

func readSchema(t *testing.T) schema {
	t.Helper()
	raw, err := os.ReadFile("../../config/crd/threshold.io_thresholdclusters.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Group    string `json:"group"`
			Scope    string `json:"scope"`
			Versions []struct {
				Name    string `json:"name"`
				Served  bool   `json:"served"`
				Storage bool   `json:"storage"`
				Schema  struct {
					OpenAPIV3Schema schema `json:"openAPIV3Schema"`
				} `json:"schema"`
				Subresources map[string]any `json:"subresources"`
			} `json:"versions"`
		} `json:"spec"`
	}
	// Decode a projection of the contract; unrelated CRD metadata is omitted.
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	if crd.Spec.Group != "threshold.io" || crd.Spec.Scope != "Namespaced" || len(crd.Spec.Versions) != 1 {
		t.Fatal("unexpected API identity")
	}
	v := crd.Spec.Versions[0]
	if v.Name != "v1alpha1" || !v.Served || !v.Storage {
		t.Fatal("unexpected version")
	}
	if _, ok := v.Subresources["scale"]; ok {
		t.Fatal("scale must not bypass Raft membership orchestration")
	}
	return v.Schema.OpenAPIV3Schema
}

func TestSchemaBoundaries(t *testing.T) {
	root := readSchema(t)
	var walk func(schema)
	walk = func(s schema) {
		if s.Type == "" {
			t.Fatal("schema node has no structural type")
		}
		if s.Pattern != "" {
			if _, err := regexp.Compile(s.Pattern); err != nil {
				t.Fatal(err)
			}
		}
		for _, key := range s.Required {
			if _, ok := s.Properties[key]; !ok {
				t.Fatalf("required property %q missing", key)
			}
		}
		for _, child := range s.Properties {
			walk(child)
		}
	}
	walk(root)
	membership := root.Properties["status"].Properties["membership"]
	if membership.Properties["volumes"].Type != "object" || membership.Properties["retirement"].Properties["volume"].Properties["uid"].Type != "string" || len(membership.Properties["retirement"].Properties["stage"].Enum) != 5 {
		t.Fatal("durable storage identity and retirement checkpoints must survive status pruning")
	}
	spec := root.Properties["spec"]
	if len(spec.Properties) != 8 || spec.Properties["runtime"].Properties["apps"].Type != "array" || spec.Properties["controlPlane"].Type != "object" {
		t.Fatal("deployment contract plus explicit runtime App declaration required")
	}
	r := spec.Properties["replicas"]
	plane := root.Properties["spec"].Properties["controlPlane"].Properties
	if plane["management"].Default != false || plane["observeLoad"].Default != false || plane["enabled"].Default != true {
		t.Fatal("unsafe control plane defaults")
	}
	if r.Default != float64(3) || len(r.Enum) != 4 || r.Enum[0] != float64(3) || r.Enum[3] != float64(9) {
		t.Fatal("bounded odd target voters required")
	}
	for _, name := range []string{"configMapName", "tlsSecretName", "credentialsSecretName"} {
		p := regexp.MustCompile(spec.Properties[name].Pattern)
		for _, value := range []string{"threshold-tls", "bootstrap.v1"} {
			if !p.MatchString(value) {
				t.Fatalf("valid reference %q rejected", value)
			}
		}
		for _, value := range []string{"", "../secret", "other/secret", "UPPER", "-bad"} {
			if p.MatchString(value) {
				t.Fatalf("invalid reference %q accepted", value)
			}
		}
	}
	p := regexp.MustCompile(spec.Properties["storage"].Properties["size"].Pattern)
	for _, value := range []string{"1Mi", "2Gi", "1Ti"} {
		if !p.MatchString(value) {
			t.Fatalf("valid storage %q rejected", value)
		}
	}
	for _, value := range []string{"0Gi", "-1Gi", "1.5Gi", "all", ""} {
		if p.MatchString(value) {
			t.Fatalf("invalid storage %q accepted", value)
		}
	}
}

func TestSampleMatchesContract(t *testing.T) {
	specSchema := readSchema(t).Properties["spec"]
	raw, err := os.ReadFile("../../config/samples/thresholdcluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var example struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Spec       map[string]any `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	if example.APIVersion != "threshold.io/v1alpha1" || example.Kind != "ThresholdCluster" {
		t.Fatal("sample API mismatch")
	}
	for _, key := range specSchema.Required {
		if _, ok := example.Spec[key]; !ok {
			t.Fatalf("sample lacks %s", key)
		}
	}
	for key, value := range example.Spec {
		s, ok := specSchema.Properties[key]
		if !ok {
			t.Fatalf("unknown sample field %s", key)
		}
		if s.Type == "string" && (value == "" || (s.Pattern != "" && !regexp.MustCompile(s.Pattern).MatchString(value.(string)))) {
			t.Fatalf("invalid sample %s", key)
		}
	}
	if example.Spec["replicas"] != float64(3) {
		t.Fatal("sample must use three replicas")
	}
	storage := example.Spec["storage"].(map[string]any)
	if !regexp.MustCompile(specSchema.Properties["storage"].Properties["size"].Pattern).MatchString(storage["size"].(string)) {
		t.Fatal("invalid sample storage")
	}
}
