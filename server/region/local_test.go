package region

import (
	"Threshold/pkg/sharding"
	"Threshold/pkg/types"
	"Threshold/server/fingerprint"
	"context"
	"testing"
)

type fakeMatcher struct {
	result fingerprint.MatchResult
	calls  int
}

func (f *fakeMatcher) Match(types.DeviceFingerprint) fingerprint.MatchResult {
	f.calls++
	return f.result
}

func TestLocalRegionMatchesThroughLegacyTree(t *testing.T) {
	resolver := sharding.NewSingleRegionResolver()
	matcher := &fakeMatcher{result: fingerprint.MatchResult{Matched: true}}
	local, err := NewLocalRegion(resolver.Descriptor(), matcher)
	if err != nil {
		t.Fatal(err)
	}
	uuid := "device-1"
	route, _ := resolver.Resolve(uuid)
	result, err := local.Match(context.Background(), route, types.DeviceFingerprint{UUID: &uuid})
	if err != nil || !result.Matched || matcher.calls != 1 {
		t.Fatalf("result=%+v calls=%d err=%v", result, matcher.calls, err)
	}
}

func TestLocalRegionRejectsWrongRouteBeforeMatcher(t *testing.T) {
	resolver := sharding.NewSingleRegionResolver()
	matcher := &fakeMatcher{result: fingerprint.MatchResult{Matched: true}}
	local, _ := NewLocalRegion(resolver.Descriptor(), matcher)
	uuid := "device-1"
	route, _ := resolver.Resolve(uuid)
	route.Descriptor.Epoch++
	if _, err := local.Match(context.Background(), route, types.DeviceFingerprint{UUID: &uuid}); err == nil {
		t.Fatal("stale route epoch was accepted")
	}
	if matcher.calls != 0 {
		t.Fatal("matcher was called for an invalid route")
	}
}
