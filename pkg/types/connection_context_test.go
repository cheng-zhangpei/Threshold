package types

import (
	"fmt"
	"sync"
	"testing"
)

func TestConnectionContextConcurrentEventSnapshots(t *testing.T) {
	ctx := &ConnectionContext{}

	const writers = 16
	const eventsPerWriter = 64
	var wg sync.WaitGroup
	wg.Add(writers)
	for writer := 0; writer < writers; writer++ {
		go func(id int) {
			defer wg.Done()
			for event := 0; event < eventsPerWriter; event++ {
				ctx.RecordEvent(fmt.Sprintf("writer-%d", id))
				_ = ctx.EventsSnapshot()
				_ = ctx.EventCounts()
				_ = ctx.WriteRatio()
			}
		}(writer)
	}
	wg.Wait()

	events := ctx.EventsSnapshot()
	if got, want := len(events), writers*eventsPerWriter; got != want {
		t.Fatalf("recorded event count = %d, want %d", got, want)
	}
	counts := ctx.EventCounts()
	for writer := 0; writer < writers; writer++ {
		if got := counts[fmt.Sprintf("writer-%d", writer)]; got != eventsPerWriter {
			t.Fatalf("writer %d event count = %d, want %d", writer, got, eventsPerWriter)
		}
	}
}

func TestActionAllowsEffectIsFailClosed(t *testing.T) {
	allowed := []Action{ALLOW, AUDIT, ALERT, QUARANTINE_AND_ALERT}
	for _, action := range allowed {
		if !action.AllowsEffect() {
			t.Errorf("%s should allow the backend effect", action)
		}
	}
	blocked := []Action{THROTTLE, BLOCK, BLOCK_DEVICE, BLOCK_LOGIN, BLOCK_WRITE_OPS, REQUIRE_2FA, BLACKLIST_DEVICE}
	for _, action := range blocked {
		if action.AllowsEffect() {
			t.Errorf("%s unexpectedly allows the backend effect", action)
		}
	}
}
