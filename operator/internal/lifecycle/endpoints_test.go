package lifecycle

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"testing"
)

func TestPublishEndpoints(t *testing.T) {
	r, c, _, cr := fixture(t)
	r.PublishEndpoints = true
	ctx := t.Context()
	c.view.Members[2].Learner = true
	ready := map[int]bool{0: true, 1: false, 2: true}
	ids := []uint64{1, 2, 3}
	publish := func(retiring string, n int) {
		t.Helper()
		if err := r.publishEndpoints(ctx, cr, ids, 3, ready, c.view, retiring); err != nil {
			t.Fatal(err)
		}
		var err error
		cr, err = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		nodes, found, e := unstructured.NestedSlice(cr.Object, "status", "membership", "endpoints")
		if e != nil || !found || len(nodes) != n {
			t.Fatal(nodes, e)
		}
		if n == 1 && nodes[0].(map[string]any)["address"] != "threshold-0.threshold-peer.demo.svc:8443" {
			t.Fatal(nodes)
		}
	}
	publish("", 1)
	publish("1", 0)
	c.view.Members[2].Learner = false
	ready[1] = true
	publish("", 3)
}
