package runtimepolicy

import (
	"context"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"testing"
)

func TestStatusTracksFailureThenLeaderVerification(t *testing.T) {
	r, cr, s, _ := fixture(t, present("app"))
	ctx := context.Background()
	check := func(state, version string) {
		t.Helper()
		current, err := r.Client.Resource(resource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		status, _, _ := unstructured.NestedMap(current.Object, "status", "runtimePolicy")
		if status["state"] != state || status["version"] != version {
			t.Fatalf("status=%v", status)
		}
	}
	s.fail = true
	if err := r.Reconcile(ctx, cr); err == nil {
		t.Fatal("expected failure")
	}
	check("Unconfirmed", "0")
	s.fail = false
	if err := r.Reconcile(ctx, cr); err != nil {
		t.Fatal(err)
	}
	check("LeaderVerified", "2")
}
