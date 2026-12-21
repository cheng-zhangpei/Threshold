package discovery

import (
	core "Threshold/controlplane/discovery"
	"Threshold/operator/internal/kubeaccess"
	"context"
	"errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/fake"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestStatusOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{resource: "ThresholdClusterList"})
	cr := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "threshold.io/v1alpha1", "kind": "ThresholdCluster", "metadata": map[string]any{"name": "demo", "namespace": "ns", "uid": "a", "generation": int64(1)}}}
	api := c.Resource(resource).Namespace("ns")
	write := func(id string) {
		t.Helper()
		cr.SetResourceVersion(id)
		unstructured.SetNestedSlice(cr.Object, []any{map[string]any{"memberID": id, "address": "demo-0.demo-peer.ns.svc:8443"}}, "status", "membership", "endpoints")
		var err error
		if id == "1" {
			_, err = api.Create(ctx, cr, metav1.CreateOptions{})
		} else {
			_, err = api.UpdateStatus(ctx, cr, metav1.UpdateOptions{})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	write("1")
	h := core.NewHub()
	ch, stop := h.Subscribe()
	defer stop()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c, "ns", "demo", h, func(err error) { t.Error(err) }) }()
	expect := func(id uint64) {
		t.Helper()
		select {
		case s := <-ch:
			nodes := s.Nodes()
			if id == 0 && len(nodes) == 0 {
				return
			}
			if len(nodes) != 1 || nodes[0].ID != id {
				t.Fatal(nodes)
			}
		case <-ctx.Done():
			t.Fatal("missing snapshot")
		}
	}
	expect(1)
	write("2")
	expect(2)
	cr.SetUID("b")
	cr.SetResourceVersion("3")
	delete(cr.Object, "status")
	if _, err := api.Update(ctx, cr, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	expect(0)
	write("4")
	expect(4)
	if err := api.Delete(ctx, "demo", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	expect(0)
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("watch did not stop")
	}
}

// 只读检查指定实验集群，不提交 CR 或修改线上状态。
func TestLiveReadOnly(t *testing.T) {
	path := os.Getenv("THRESHOLD_DISCOVERY_KUBECONFIG")
	if path == "" {
		t.Skip("opt-in live API check")
	}
	cfg, err := kubeaccess.LoadOperator(path, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	c, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	api := c.Resource(resource).Namespace("threshold-system")
	opts := metav1.ListOptions{FieldSelector: "metadata.name=threshold"}
	list, e := api.List(ctx, opts)
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range list.Items {
		_, ok, _ := unstructured.NestedSlice(item.Object, "status", "membership", "endpoints")
		t.Log("CR", item.GetName(), "endpoints published", ok)
	}
	opts.ResourceVersion = list.GetResourceVersion()
	w, e := api.Watch(ctx, opts)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Stop()
	t.Log("filtered LIST + WATCH established; objects:", len(list.Items))
}
