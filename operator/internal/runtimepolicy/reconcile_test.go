package runtimepolicy

import (
	pb "Threshold/pkg/proto/pb"
	"context"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
	"testing"
)

type memorySession struct {
	apps    map[string]*pb.AppResource
	version uint64
	writes  int
	fail    bool
	closed  bool
	before  func()
}

func (s *memorySession) List(context.Context) (*pb.ListAppsResponse, error) {
	r := &pb.ListAppsResponse{Version: s.version}
	for _, a := range s.apps {
		r.Apps = append(r.Apps, a)
	}
	if s.before != nil {
		s.before()
	}
	return r, nil
}
func (s *memorySession) Upsert(_ context.Context, v uint64, a *pb.AppResource) (*pb.AppMutationResponse, error) {
	if s.fail {
		return &pb.AppMutationResponse{Reason: "version conflict"}, nil
	}
	if v != s.version {
		return nil, fmt.Errorf("CAS")
	}
	s.apps[a.Id] = a
	s.version++
	s.writes++
	return &pb.AppMutationResponse{Success: true, Version: s.version}, nil
}
func (s *memorySession) Delete(_ context.Context, v uint64, id string) (*pb.AppMutationResponse, error) {
	if v != s.version {
		return nil, fmt.Errorf("CAS")
	}
	delete(s.apps, id)
	s.version++
	s.writes++
	return &pb.AppMutationResponse{Success: true}, nil
}
func (s *memorySession) Close() error { s.closed = true; return nil }

type connector struct {
	s     *memorySession
	calls int
}

func (c *connector) Connect(context.Context, *unstructured.Unstructured) (Session, error) {
	c.calls++
	return c.s, nil
}
func fixture(t *testing.T, apps ...map[string]any) (*Reconciler, *unstructured.Unstructured, *memorySession, *connector) {
	t.Helper()
	items := []any{}
	for _, a := range apps {
		items = append(items, a)
	}
	cr := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "threshold.io/v1alpha1", "kind": "ThresholdCluster", "metadata": map[string]any{"name": "threshold", "namespace": "demo", "uid": "uid", "generation": int64(1)}, "spec": map[string]any{"runtime": map[string]any{"apps": items}}}}
	client := fake.NewSimpleDynamicClient(runtime.NewScheme(), cr)
	s := &memorySession{apps: map[string]*pb.AppResource{}, version: 1}
	c := &connector{s: s}
	return &Reconciler{Client: client, Connector: c}, cr, s, c
}
func present(id string) map[string]any {
	return map[string]any{"id": id, "backends": []any{"backend:8080"}, "domains": []any{"demo.internal"}}
}
func TestIdempotentScopedAndDelete(t *testing.T) {
	r, cr, s, _ := fixture(t, present("a"))
	s.apps["unmanaged"] = &pb.AppResource{Id: "unmanaged"}
	if e := r.Reconcile(context.Background(), cr); e != nil {
		t.Fatal(e)
	}
	if e := r.Reconcile(context.Background(), cr); e != nil {
		t.Fatal(e)
	}
	if s.writes != 1 || s.apps["unmanaged"] == nil || !s.closed {
		t.Fatal("重复写入或误删非托管 App")
	}
	unstructured.SetNestedSlice(cr.Object, []any{map[string]any{"id": "a", "state": "absent"}}, "spec", "runtime", "apps")
	r.Client.Resource(resource).Namespace("demo").Update(context.Background(), cr, metav1.UpdateOptions{})
	if e := r.Reconcile(context.Background(), cr); e != nil {
		t.Fatal(e)
	}
	if s.apps["a"] != nil || s.apps["unmanaged"] == nil {
		t.Fatal("显式删除作用域错误")
	}
}
func TestConflictRetryAndPoolPreserved(t *testing.T) {
	r, cr, s, _ := fixture(t, present("a"))
	s.apps["a"] = &pb.AppResource{Id: "a", Backends: []string{"old:8080"}, Pool: &pb.AppPoolConfig{MaxPerHost: 11}}
	s.fail = true
	if e := r.Reconcile(context.Background(), cr); e == nil {
		t.Fatal("冲突应失败")
	}
	s.fail = false
	if e := r.Reconcile(context.Background(), cr); e != nil {
		t.Fatal(e)
	}
	if s.apps["a"].Pool.MaxPerHost != 11 {
		t.Fatal("未声明的连接池被覆盖")
	}
}
func TestStaleParentBlocksWrite(t *testing.T) {
	r, cr, s, _ := fixture(t, present("a"))
	s.before = func() {
		newCR := cr.DeepCopy()
		newCR.SetGeneration(2)
		r.Client.Resource(resource).Namespace("demo").Update(context.Background(), newCR, metav1.UpdateOptions{})
	}
	if e := r.Reconcile(context.Background(), cr); e == nil || s.writes != 0 {
		t.Fatal("过期 CR 仍写入")
	}
}
func TestNoRuntimeDoesNotConnect(t *testing.T) {
	r, cr, _, c := fixture(t)
	unstructured.RemoveNestedField(cr.Object, "spec", "runtime")
	if e := r.Reconcile(context.Background(), cr); e != nil || c.calls != 0 {
		t.Fatal("未启用仍连接")
	}
}
func TestMalformedDesiredRejected(t *testing.T) {
	for _, a := range []map[string]any{{"id": "a"}, {"id": "a", "state": "absent", "backends": []any{"x:80"}}, {"id": "a", "state": "unknown"}, {"id": "a", "backends": []any{"not-an-address"}}} {
		r, cr, _, c := fixture(t, a)
		if e := r.Reconcile(context.Background(), cr); e == nil || c.calls != 0 {
			t.Fatal("非法配置触发连接")
		}
	}
	r, cr, _, c := fixture(t, present("a"), present("a"))
	if e := r.Reconcile(context.Background(), cr); e == nil || c.calls != 0 {
		t.Fatal("重复 ID 通过")
	}
}
