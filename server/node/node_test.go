package node

import (
	"Threshold/pkg/sharding"
	"Threshold/pkg/types"
	"Threshold/server/fingerprint"
	"Threshold/server/region"
	"Threshold/server/security"
	"context"
	"errors"
	"testing"
)

type fakeRegion struct {
	descriptor sharding.Descriptor
	result     fingerprint.MatchResult
	err        error
	calls      int
	onMatch    func()
}

func (f *fakeRegion) Descriptor() sharding.Descriptor { return f.descriptor }
func (f *fakeRegion) Match(context.Context, sharding.Route, types.DeviceFingerprint) (fingerprint.MatchResult, error) {
	f.calls++
	if f.onMatch != nil {
		f.onMatch()
	}
	return f.result, f.err
}

type fakeRuntime struct {
	planCalls int
	closed    int
}

func (f *fakeRuntime) Process(*security.ForwardRequest) *security.ForwardResponse {
	return &security.ForwardResponse{}
}
func (f *fakeRuntime) Reload(security.RuntimeConfig) error { return nil }
func (f *fakeRuntime) PlanStream(req *security.StreamRequest) (*security.StreamPlan, error) {
	f.planCalls++
	return &security.StreamPlan{Target: req.Target, AppID: "app-1"}, nil
}
func (f *fakeRuntime) Close() error { f.closed++; return nil }

func newTestNode(t *testing.T, result fingerprint.MatchResult, runtime security.Runtime) (*Node, *fakeRegion) {
	t.Helper()
	resolver := sharding.NewSingleRegionResolver()
	store := &fakeRegion{descriptor: resolver.Descriptor(), result: result}
	n, err := New(Config{NodeID: "node-1"}, resolver, []region.Store{store}, runtime)
	if err != nil {
		t.Fatal(err)
	}
	return n, store
}

func TestAuthorizeStreamRunsRegionBeforeSharedRuntime(t *testing.T) {
	runtime := &fakeRuntime{}
	n, store := newTestNode(t, fingerprint.MatchResult{Matched: true}, runtime)
	store.onMatch = func() {
		if runtime.planCalls != 0 {
			t.Fatal("security runtime ran before Region match")
		}
	}
	uuid := "device-1"
	plan, err := n.AuthorizeStream(context.Background(), StreamRequest{
		ConnID: "conn-1", DeviceUUID: uuid, Target: "127.0.0.1:6379",
		Fingerprint: types.DeviceFingerprint{UUID: &uuid},
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || runtime.planCalls != 1 {
		t.Fatalf("region calls=%d runtime calls=%d", store.calls, runtime.planCalls)
	}
	if plan.Route.Descriptor.RegionID != sharding.SingleRegionID || plan.AppID != "app-1" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

type fixedResolver struct {
	route sharding.Route
}

func (r fixedResolver) Resolve(string) (sharding.Route, error) { return r.route, nil }

func TestAuthorizeStreamRejectsRegionNotHostedByNode(t *testing.T) {
	localResolver := sharding.NewSingleRegionResolver()
	store := &fakeRegion{descriptor: localResolver.Descriptor(), result: fingerprint.MatchResult{Matched: true}}
	route, _ := localResolver.Resolve("device-1")
	route.Descriptor.RegionID = 2
	n, err := New(Config{NodeID: "node-1"}, fixedResolver{route: route}, []region.Store{store}, nil)
	if err != nil {
		t.Fatal(err)
	}
	uuid := "device-1"
	if _, err := n.AuthorizeStream(context.Background(), StreamRequest{
		DeviceUUID: uuid, Target: "127.0.0.1:6379", Fingerprint: types.DeviceFingerprint{UUID: &uuid},
	}); err == nil {
		t.Fatal("route to an unhosted Region was accepted")
	}
	if store.calls != 0 {
		t.Fatal("hosted Region was called for another Region's route")
	}
}

func TestAuthorizeStreamFingerprintFailureStopsBeforeRuntime(t *testing.T) {
	runtime := &fakeRuntime{}
	n, _ := newTestNode(t, fingerprint.MatchResult{Matched: false, Blocked: true}, runtime)
	uuid := "device-1"
	_, err := n.AuthorizeStream(context.Background(), StreamRequest{
		DeviceUUID: uuid, Target: "127.0.0.1:6379", Fingerprint: types.DeviceFingerprint{UUID: &uuid},
	})
	if !errors.Is(err, ErrFingerprintRejected) {
		t.Fatalf("err=%v, want ErrFingerprintRejected", err)
	}
	if runtime.planCalls != 0 {
		t.Fatal("security runtime was called after Region rejection")
	}
}

func TestNodeCloseOwnsSharedRuntime(t *testing.T) {
	runtime := &fakeRuntime{}
	n, _ := newTestNode(t, fingerprint.MatchResult{Matched: true}, runtime)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.closed != 1 {
		t.Fatalf("runtime closed %d times", runtime.closed)
	}
}
