package controller

import (
	"context"
	"log"
	"strings"
	"testing"
	"time"

	"Threshold/operator/internal/observation"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
)

func TestChildInformerWakesParentAndServesCache(t *testing.T) {
	parent := cluster("existing")
	parent.SetUID("cluster-uid")
	if err := unstructured.SetNestedField(parent.Object, "bootstrap", "spec", "configMapName"); err != nil {
		t.Fatal(err)
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		Resource: "ThresholdClusterList", observation.Pods: "PodList", observation.Claims: "PersistentVolumeClaimList",
		observation.StatefulSets: "StatefulSetList", observation.Services: "ServiceList", observation.ConfigMaps: "ConfigMapList",
	}, parent)
	out := &safeLog{}
	c, err := New(client, "demo", log.New(out, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	observed := observation.New(client, "demo")
	if _, err := observed.Get(observation.ConfigMaps, "demo", "bootstrap"); err == nil || apierrors.IsNotFound(err) {
		t.Fatalf("unsynced cache must not be mistaken for missing resource: %v", err)
	}
	if err := c.WatchChildren(observed); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("controller did not stop")
		}
	})
	seen := func() int { return strings.Count(out.String(), "observed cluster: key=demo/existing") }
	await(t, "initial reconcile", func() bool { return seen() == 1 })
	source := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"namespace": "demo", "name": "bootstrap", "resourceVersion": "1"},
		"data":     map[string]any{"server.yaml": "original"},
	}}
	if _, err := client.Resource(observation.ConfigMaps).Namespace("demo").Create(ctx, source, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, "template event woke parent without CR change", func() bool { return seen() == 2 })
	got, err := observed.Get(observation.ConfigMaps, "demo", "bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	got.SetName("mutated")
	got, err = observed.Get(observation.ConfigMaps, "demo", "bootstrap")
	if err != nil || got.GetName() != "bootstrap" {
		t.Fatalf("cached object was modified: %v %v", got, err)
	}
	if err := client.Resource(observation.ConfigMaps).Namespace("demo").Delete(ctx, "bootstrap", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, "template deletion woke parent", func() bool { return seen() == 3 })
	if _, err := observed.Get(observation.ConfigMaps, "demo", "bootstrap"); !apierrors.IsNotFound(err) {
		t.Fatalf("expected cached NotFound after delete: %v", err)
	}
	for _, action := range client.Actions() {
		if action.GetVerb() == "get" {
			t.Fatal("child observation issued an API GET")
		}
	}
}

func TestChildUpdateIgnoresVersionChurnButNotReadiness(t *testing.T) {
	a := &unstructured.Unstructured{Object: map[string]any{
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "False"}}},
	}}
	b := a.DeepCopy()
	b.SetResourceVersion("2")
	if childChanged(observation.Pods, a, b) {
		t.Fatal("version-only change caused a wake-up")
	}
	b.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
	if !childChanged(observation.Pods, a, b) {
		t.Fatal("readiness transition was ignored")
	}
}
