package main

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
	"testing"
)

func TestOwnership(t *testing.T) {
	for _, tc := range []struct {
		state, id string
		want      codes.Code
	}{
		{"present", "owned", codes.FailedPrecondition}, {"absent", "owned", codes.FailedPrecondition}, {"absent", "", codes.FailedPrecondition}, {"present", "free", codes.OK}, {"bad", "free", codes.FailedPrecondition},
	} {
		a := map[string]any{"id": "owned", "state": tc.state}
		if tc.state == "present" {
			a["backends"] = []any{"demo:8080"}
		}
		cr := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "threshold.io/v1alpha1", "kind": "ThresholdCluster", "metadata": map[string]any{"name": "demo", "namespace": "ns"}, "spec": map[string]any{"runtime": map[string]any{"apps": []any{a}}}}}
		client := fake.NewSimpleDynamicClient(runtime.NewScheme(), cr)
		if e := ownershipCheck(client, "ns", "demo")(t.Context(), tc.id); status.Code(e) != tc.want {
			t.Fatalf("%v: %v", tc, e)
		}
		if e := ownershipCheck(client, "other", "demo")(t.Context(), tc.id); status.Code(e) != codes.Unavailable {
			t.Fatal(e)
		}
	}
}
