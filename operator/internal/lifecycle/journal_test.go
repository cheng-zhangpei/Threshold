package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	ktesting "k8s.io/client-go/testing"
)

// 每轮重新创建协调器，故意不保留任何进程内执行阶段。
func runRounds(t *testing.T, r *Reconciler, c *fakeControl, w *fakeWriter, want int64) {
	t.Helper()
	ctx := context.Background()
	cr, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	_ = unstructured.SetNestedField(cr.Object, want, "spec", "replicas")
	cr.SetGeneration(cr.GetGeneration() + 1)
	if _, err := r.Client.Resource(crResource).Namespace("demo").Update(ctx, cr, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 80; i++ {
		for j := range c.view.Members {
			c.view.Members[j].Match = c.view.Commit
		}
		cr, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
		err := r.Reconcile(ctx, cr)
		if err == nil {
			return
		}
		var pending Pending
		if !errors.As(err, &pending) && err.Error() != "response lost after commit" {
			t.Fatal(err)
		}
		r = &Reconciler{Client: r.Client, Connector: c, Writer: w}
	}
	t.Fatal("coordination did not converge")
}

func TestLeaderRetirementAndRestartedJournal(t *testing.T) {
	r, c, w, _ := fixture(t)
	runRounds(t, r, c, w, 5)
	c.view.Leader = 5
	c.events = nil
	runRounds(t, r, c, w, 3)
	if fmt.Sprint(c.events) != "[transfer:1 remove:5 remove:4]" {
		t.Fatal(c.events)
	}
	cr, _ := r.Client.Resource(crResource).Namespace("demo").Get(context.Background(), "threshold", metav1.GetOptions{})
	var journal retirement
	if _, err := decodeStatus(cr, "retirement", &journal); err != nil {
		t.Fatal(err)
	}
	if journal.Stage != "Retained" || journal.Volume.UID != "pvc-3" {
		t.Fatalf("incomplete retirement: %+v", journal)
	}
	for _, ordinal := range []int{3, 4} {
		if _, err := r.Client.Resource(claimResource).Namespace("demo").Get(context.Background(), fmt.Sprintf("data-threshold-%d", ordinal), metav1.GetOptions{}); err != nil {
			t.Fatal("retained PVC lost", err)
		}
	}
}

// 转移 RPC 只是接受请求：没有观察到新 Leader，不能 Remove 或减少副本。
type acceptingTransfer struct {
	*fakeControl
	calls int
}

func (s *acceptingTransfer) Transfer(context.Context, uint64, uint64, uint64) error {
	s.calls++
	return nil
}
func TestTransferAcceptanceDoesNotAuthorizeRemoval(t *testing.T) {
	r, c, w, _ := fixture(t)
	runRounds(t, r, c, w, 5)
	c.view.Leader = 5
	ctx := context.Background()
	cr, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	sts, _ := r.Client.Resource(stsResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	ids, _ := savedIDs(cr)
	_ = r.startRetirement(ctx, cr, sts, Step{ID: 5, Ordinal: 4}, ids)
	s := &acceptingTransfer{fakeControl: c}
	c.events = nil
	for i := 0; i < 4; i++ {
		cr, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
		if handled, err := r.resumeRetirement(ctx, cr, ids, c.view, s); !handled || err == nil {
			t.Fatal("expected pending transfer", err)
		}
	}
	if s.calls == 0 || len(c.events) != 0 || w.count != 5 {
		t.Fatal("transfer acceptance treated as completion", c.events, w.count)
	}
}

func TestRetirementSurvivesSpecReversalAndLostRemoveResponse(t *testing.T) {
	r, c, w, _ := fixture(t)
	runRounds(t, r, c, w, 5)
	ctx := context.Background()
	cr, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	sts, _ := r.Client.Resource(stsResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	ids, _ := savedIDs(cr)
	_ = r.startRetirement(ctx, cr, sts, Step{ID: 5, Ordinal: 4}, ids)
	c.lose = true
	cr, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	if err := r.Reconcile(ctx, cr); err == nil || err.Error() != "response lost after commit" {
		t.Fatal(err)
	}
	// 用户恢复 5 副本，先完成 ID5 的退役和 Pod 停止，再用 ID6 扩回来。
	runRounds(t, r, c, w, 5)
	if w.count != 5 {
		t.Fatal(w.count)
	}
	cr, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	ids, _ = savedIDs(cr)
	if ids[4] != 6 {
		t.Fatal("retired ID reused", ids)
	}
	for _, m := range c.view.Members {
		if m.ID == 5 {
			t.Fatal("old member resurrected")
		}
	}
}

func TestPVCUIDReplacementAndDisappearanceBlockRecovery(t *testing.T) {
	for _, scenario := range []string{"replacement", "missing"} {
		t.Run(scenario, func(t *testing.T) {
			r, c, w, _ := fixture(t)
			runRounds(t, r, c, w, 5)
			ctx := context.Background()
			cr, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
			sts, _ := r.Client.Resource(stsResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
			ids, _ := savedIDs(cr)
			_ = r.startRetirement(ctx, cr, sts, Step{ID: 5, Ordinal: 4}, ids)
			pvc, _ := r.Client.Resource(claimResource).Namespace("demo").Get(ctx, "data-threshold-4", metav1.GetOptions{})
			if scenario == "replacement" {
				pvc.SetUID("new-pvc-same-name-same-label")
				_, _ = r.Client.Resource(claimResource).Namespace("demo").Update(ctx, pvc, metav1.UpdateOptions{})
			} else {
				_ = r.Client.Resource(claimResource).Namespace("demo").Delete(ctx, pvc.GetName(), metav1.DeleteOptions{})
			}
			before := len(c.events)
			cr, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
			if err := r.Reconcile(ctx, cr); err == nil || !strings.Contains(err.Error(), "PVC") {
				t.Fatal("replacement accepted", err)
			}
			if len(c.events) != before || w.count != 5 {
				t.Fatal("side effect after storage identity loss")
			}
		})
	}
}

func TestIntentPatchFailureHasNoSideEffect(t *testing.T) {
	r, c, w, _ := fixture(t)
	runRounds(t, r, c, w, 5)
	w.client.PrependReactor("patch", "thresholdclusters", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("API unavailable")
	})
	ctx := context.Background()
	cr, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	_ = unstructured.SetNestedField(cr.Object, int64(3), "spec", "replicas")
	_, _ = r.Client.Resource(crResource).Namespace("demo").Update(ctx, cr, metav1.UpdateOptions{})
	before := len(c.events)
	if err := r.Reconcile(ctx, cr); err == nil || err.Error() != "API unavailable" {
		t.Fatal(err)
	}
	if len(c.events) != before || w.count != 5 {
		t.Fatal("mutation before durable intent")
	}
}

func TestCancelLearnerBeforePodAndPVCAreCreated(t *testing.T) {
	r, c, w, cr := fixture(t)
	ctx := context.Background()
	if err := r.save(ctx, cr, []uint64{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	c.view.Members = append(c.view.Members, Member{ID: 4, Learner: true})
	// Add 已提交，目标又改回 3。这个成员从未创建过 Pod 或 PVC，也要记退役意图。
	runRounds(t, r, c, w, 3)
	if w.count != 3 || fmt.Sprint(c.events) != "[remove:4]" {
		t.Fatal(w.count, c.events)
	}
	cr, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	var journal retirement
	_, err := decodeStatus(cr, "retirement", &journal)
	if err != nil || journal.Stage != "Retained" || journal.Volume.UID != "" {
		t.Fatal(journal, err)
	}
}
