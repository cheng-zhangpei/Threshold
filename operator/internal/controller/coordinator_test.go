package controller

import (
	"Threshold/operator/internal/lifecycle"
	"context"
	"errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"log"
	"testing"
	"time"
)

type coordinating struct {
	calls   int
	pending bool
}

func (c *coordinating) Reconcile(context.Context, *unstructured.Unstructured) error {
	c.calls++
	if c.pending {
		return lifecycle.Pending{Stage: "learner catching up"}
	}
	return nil
}
func TestCoordinatorOrdersRuntimeAfterMembershipStep(t *testing.T) {
	cr := cluster("threshold")
	cr.SetUID("uid")
	_, client, output := fixture(t, cr)
	member := &coordinating{pending: true}
	policy := &coordinating{}
	c, e := NewWithCoordinator(client, "demo", log.New(output, "", 0), member, policy)
	if e != nil {
		t.Fatal(e)
	}
	// 只验证单轮协调次序；独立 informer 启动由现有 Run 测试覆盖。
	if e = c.informer.GetIndexer().Add(cr); e != nil {
		t.Fatal(e)
	}
	e = c.reconcile(context.Background(), "demo/threshold")
	var p lifecycle.Pending
	if !errors.As(e, &p) || member.calls != 1 || policy.calls != 0 {
		t.Fatal("policy bypassed incomplete membership step", e)
	}
	member.pending = false
	if e = c.reconcile(context.Background(), "demo/threshold"); e != nil || policy.calls != 1 {
		t.Fatal(e)
	}
	c.queue.ShutDown()
}
func TestPendingIsNotFailureBackoff(t *testing.T) {
	cr := cluster("threshold")
	cr.SetUID("uid")
	_, client, output := fixture(t, cr)
	member := &coordinating{pending: true}
	c, e := NewWithCoordinator(client, "demo", log.New(output, "", 0), member, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.queue.ShutDown()
	c.informer.GetIndexer().Add(cr)
	c.queue.Add("demo/threshold")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c.processNext(ctx)
	if c.queue.NumRequeues("demo/threshold") != 0 {
		t.Fatal("normal catchup treated as failed operation")
	}
}
