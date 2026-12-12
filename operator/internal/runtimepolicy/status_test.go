package runtimepolicy

import (
	pb "Threshold/pkg/proto/pb"
	"context"
	"errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"testing"
)

type lostReplySession struct{ *memorySession }

func (s lostReplySession) Upsert(ctx context.Context, v uint64, app *pb.AppResource) (*pb.AppMutationResponse, error) {
	if _, err := s.memorySession.Upsert(ctx, v, app); err != nil {
		return nil, err
	}
	return nil, errors.New("simulated lost reply after commit")
}

type lostReplyConnector struct{ session Session }

func (c lostReplyConnector) Connect(context.Context, *unstructured.Unstructured) (Session, error) {
	return c.session, nil
}

func TestLostReplyReconcilesWithoutSecondMutation(t *testing.T) {
	r, cr, s, normal := fixture(t, present("app"))
	r.Connector = lostReplyConnector{lostReplySession{s}}
	if err := r.Reconcile(context.Background(), cr); err == nil || s.writes != 1 {
		t.Fatalf("first round: writes=%d err=%v", s.writes, err)
	}
	r.Connector = normal
	if err := r.Reconcile(context.Background(), cr); err != nil || s.writes != 1 {
		t.Fatalf("recovery: writes=%d err=%v", s.writes, err)
	}
	obj, err := r.Client.Resource(resource).Namespace("demo").Get(context.Background(), "threshold", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ := unstructured.NestedString(obj.Object, "status", "runtimePolicy", "state")
	if state != "LeaderVerified" {
		t.Fatal(state)
	}
}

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
