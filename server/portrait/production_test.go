package portrait

import (
	"fmt"
	"testing"
	"time"

	"Threshold/pkg/types"
)

func TestProductionBoundedEvidenceExactAggregatesAndIdempotentClose(t *testing.T) {
	store := newPortraitTestStore(t)
	ctx := &types.ConnectionContext{ConnectionID: "long", UserID: "user", DeviceUUID: "device", ConnectedAt: time.Now(), EndedAt: time.Now().Add(time.Second)}
	for i := 0; i < 5000; i++ {
		method := "GET"
		if i%2 == 0 {
			method = "PUT"
		}
		ctx.RecordEvent(fmt.Sprintf("%s /objects/%d", method, i))
	}
	if len(ctx.EventsSnapshot()) != 4096 || len(ctx.EventCounts()) > 258 || ctx.EventTotal() != 5000 || ctx.WriteRatio() != 0.5 {
		t.Fatalf("unbounded or inaccurate aggregate: events=%d keys=%d total=%d ratio=%f", len(ctx.EventsSnapshot()), len(ctx.EventCounts()), ctx.EventTotal(), ctx.WriteRatio())
	}
	summary, err := store.RecordConnection(ctx.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalEvents != 5000 || summary.WriteRatio != 0.5 || summary.DurationSec < 0.9 || summary.DurationSec > 1.1 {
		t.Fatalf("summary incorrect: %+v", summary)
	}
	duplicate, err := store.RecordConnection(ctx.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	profile := store.GetProfile("user")
	if !duplicate.Replayed || profile.TotalConnections != 1 || profile.TotalWriteOps != 2500 || profile.TotalEvents != 5000 {
		t.Fatalf("duplicate close counted twice: %+v %+v", duplicate, profile)
	}
}
