package controller

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/operator/internal/resources"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/tools/cache"
)

// Watcher and worker can log concurrently. Keep test observation race-safe.
type safeLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
func (s *safeLog) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

func cluster(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "threshold.io/v1alpha1", "kind": "ThresholdCluster",
		"metadata": map[string]any{"namespace": "demo", "name": name, "generation": int64(1), "resourceVersion": "1"},
		"spec":     map[string]any{"image": "example/image:v1", "credentialsSecretName": "never-log-this-reference"},
	}}
}

func fixture(t *testing.T, objects ...runtime.Object) (*Controller, *fake.FakeDynamicClient, *safeLog) {
	t.Helper()
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{Resource: "ThresholdClusterList"}, objects...)
	output := &safeLog{}
	c, err := New(client, "demo", log.New(output, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.queue.ShutDown)
	return c, client, output
}

func await(t *testing.T, what string, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func TestObserveLifecycle(t *testing.T) {
	other := cluster("outside")
	other.SetNamespace("elsewhere")
	c, client, output := fixture(t, cluster("existing"), other)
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
	await(t, "initial LIST observed", func() bool { return strings.Contains(output.String(), "key=demo/existing") })
	resources := client.Resource(Resource).Namespace("demo")
	obj, err := resources.Create(ctx, cluster("new"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	await(t, "create event observed", func() bool { return strings.Contains(output.String(), "key=demo/new generation=1") })
	obj.SetGeneration(2)
	obj.SetResourceVersion("2")
	if _, err := resources.Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, "update event observed", func() bool { return strings.Contains(output.String(), "key=demo/new generation=2") })
	if err := resources.Delete(ctx, "new", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, "delete event observed", func() bool { return strings.Contains(output.String(), "observed absence: key=demo/new") })
	if strings.Contains(output.String(), "elsewhere") || strings.Contains(output.String(), "never-log-this-reference") {
		t.Fatal("out-of-scope resource or spec leaked into logs")
	}
	for _, action := range client.Actions() {
		if action.GetVerb() == "get" {
			t.Fatal("reconcile unexpectedly issued an API GET")
		}
	}
	t.Log("initial LIST -> add/update/delete WATCH -> queue -> local cache -> observe-only reconcile; cancellation stops watcher and worker")
	t.Log("local fake-API observations:\n" + output.String())
}

func TestQueueDeduplicationAndTombstone(t *testing.T) {
	c, _, _ := fixture(t)
	obj := cluster("one")
	c.enqueue(obj)
	c.enqueue(obj)
	c.enqueue(cache.DeletedFinalStateUnknown{Key: "demo/one", Obj: obj})
	c.enqueue(clusterOutsideNamespace())
	c.enqueue("invalid event")
	if c.queue.Len() != 1 {
		t.Fatalf("queue length=%d", c.queue.Len())
	}
	key, _ := c.queue.Get()
	if key != "demo/one" {
		t.Fatal(key)
	}
	// An event received DURING reconcile is remembered for one follow-up pass.
	c.enqueue(obj)
	c.enqueue(obj)
	if c.queue.Len() != 0 {
		t.Fatal("same key concurrently queued while processing")
	}
	c.queue.Done(key)
	if c.queue.Len() != 1 {
		t.Fatal("update during processing lost")
	}
}

func clusterOutsideNamespace() *unstructured.Unstructured {
	obj := cluster("outside")
	obj.SetNamespace("elsewhere")
	return obj
}

// Inject a cache-read failure without changing the real informer/queue path.
type failingLister struct {
	cache.GenericLister
	calls atomic.Int32
}
type failingNamespaceLister struct {
	cache.GenericNamespaceLister
	parent *failingLister
}

func (l *failingLister) ByNamespace(ns string) cache.GenericNamespaceLister {
	return &failingNamespaceLister{GenericNamespaceLister: l.GenericLister.ByNamespace(ns), parent: l}
}
func (l *failingNamespaceLister) Get(name string) (runtime.Object, error) {
	if l.parent.calls.Add(1) == 1 {
		return nil, fmt.Errorf("injected cache read failure")
	}
	return l.GenericNamespaceLister.Get(name)
}

func TestRetryAndCurrentCacheState(t *testing.T) {
	obj := cluster("one")
	obj.SetGeneration(9)
	apiObj := obj.DeepCopy()
	apiObj.SetGeneration(10)
	c, client, output := fixture(t, apiObj)
	if err := c.informer.GetIndexer().Add(obj); err != nil {
		t.Fatal(err)
	}
	c.lister = &failingLister{GenericLister: c.lister}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wake := context.AfterFunc(ctx, c.queue.ShutDown)
	defer wake()
	c.enqueue(cluster("one")) // Event=1, cache=9, API=10: use the cache, not either other source.
	if !c.processNext(ctx) || c.queue.NumRequeues("demo/one") != 1 {
		t.Fatal("failure was not rate-limited")
	}
	if !c.processNext(ctx) || c.queue.NumRequeues("demo/one") != 0 {
		t.Fatal("success did not reset retry state")
	}
	if !strings.Contains(output.String(), "generation=9") {
		t.Fatal("did not read current cache state")
	}
	if len(client.Actions()) != 0 {
		t.Fatal("cache reconciliation unexpectedly accessed API")
	}
}

func TestAbsenceDeletionAndInvalidScope(t *testing.T) {
	obj := cluster("terminating")
	now := metav1.Now()
	obj.SetDeletionTimestamp(&now)
	obj.SetFinalizers([]string{"test/finalizer"})
	c, client, output := fixture(t, obj)
	if err := c.informer.GetIndexer().Add(obj); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"demo/missing", "demo/terminating"} {
		if err := c.reconcile(context.Background(), key); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"elsewhere/name", "name", "demo/"} {
		if err := c.reconcile(context.Background(), key); err == nil {
			t.Fatalf("invalid key accepted: %s", key)
		}
	}
	if !strings.Contains(output.String(), "observed deletion") {
		t.Fatal("terminating resource not recognized")
	}
	if len(client.Actions()) != 0 {
		t.Fatal("absence/deletion checks unexpectedly accessed API")
	}
}

func TestCacheCopyIsolationAndCancellation(t *testing.T) {
	c, client, _ := fixture(t)
	obj := cluster("one")
	if err := c.informer.GetIndexer().Add(obj); err != nil {
		t.Fatal(err)
	}
	copy, err := c.cachedCluster("demo", "one")
	if err != nil {
		t.Fatal(err)
	}
	copy.SetGeneration(42)
	if err := unstructured.SetNestedField(copy.Object, "changed", "spec", "image"); err != nil {
		t.Fatal(err)
	}
	unchanged, err := c.cachedCluster("demo", "one")
	if err != nil {
		t.Fatal(err)
	}
	image, _, _ := unstructured.NestedString(unchanged.Object, "spec", "image")
	if unchanged.GetGeneration() != 1 || image != "example/image:v1" {
		t.Fatal("copy mutation corrupted shared cache")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.reconcile(ctx, "demo/one"); err != context.Canceled {
		t.Fatal("cancelled reconcile proceeded")
	}
	if len(client.Actions()) != 0 {
		t.Fatal("unexpected API request")
	}
}

func TestCancelledStartup(t *testing.T) {
	c, _, _ := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.queue.ShuttingDown() {
		t.Fatal("queue not shut down")
	}
}

func TestNamespaceRequired(t *testing.T) {
	_, client, output := fixture(t)
	for _, ns := range []string{"", "../demo", "UPPER", "demo/name"} {
		if _, err := New(client, ns, log.New(output, "", 0)); err == nil {
			t.Fatalf("invalid namespace accepted: %q", ns)
		}
	}
}

func TestWritableControllerCreatesChildren(t *testing.T) {
	cr := cluster("threshold")
	cr.SetUID("test-cluster-uid")
	cr.Object["spec"] = map[string]any{
		"image": "example/server:v1", "replicas": int64(3), "configMapName": "bootstrap",
		"tlsSecretName": "tls", "credentialsSecretName": "credentials",
		"storage": map[string]any{"size": "2Gi", "storageClassName": "standard"},
	}
	c, client, output := fixture(t, cr)
	source := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "bootstrap", "namespace": "demo"},
		"data": map[string]any{"server.yaml": "{}\n", "router_rules.yaml": "rules: []\n"},
	}}
	if _, err := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}).Namespace("demo").Create(context.Background(), source, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	c.writer = resources.NewWriter(client) // Configure before Run, never concurrently.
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
			t.Error("writable controller did not stop")
		}
	})
	await(t, "children created", func() bool { return strings.Contains(output.String(), "resources ensured: key=demo/threshold") })
	desired, err := c.writer.Prepare(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range desired {
		obj, err := client.Resource(item.Resource).Namespace("demo").Get(ctx, item.Desired.GetName(), metav1.GetOptions{})
		if err != nil || metav1.GetControllerOf(obj) == nil {
			t.Fatal("missing owned child", err)
		}
	}
	if len(desired) != 4 {
		t.Fatal("generated configuration missing")
	}
	t.Log("real informer -> queue -> cache -> bootstrap -> fake API creates ConfigMap, two Services and StatefulSet; not a live-cluster deployment")
}
