package output

import (
	"testing"
	"time"

	"Threshold/pkg/types"
)

func TestOutputBuffer_PutAndPull(t *testing.T) {
	buf := NewOutputBuffer()

	msg1 := Message{
		Request:  &types.ParsedRequest{ConnectionID: "c1"},
		Decision: &types.Decision{Action: types.ALLOW},
	}
	msg2 := Message{
		Request:  &types.ParsedRequest{ConnectionID: "c2"},
		Decision: &types.Decision{Action: types.ALLOW},
	}

	buf.Put(msg1)
	buf.Put(msg2)

	if buf.Len() != 2 {
		t.Errorf("Len() = %d, want 2", buf.Len())
	}

	msgs := buf.Pull()
	if len(msgs) != 2 {
		t.Fatalf("Pull() got %d messages, want 2", len(msgs))
	}
	if msgs[0].Request.ConnectionID != "c1" {
		t.Errorf("msgs[0].ConnectionID = %q, want c1", msgs[0].Request.ConnectionID)
	}
	if msgs[1].Request.ConnectionID != "c2" {
		t.Errorf("msgs[1].ConnectionID = %q, want c2", msgs[1].Request.ConnectionID)
	}

	if buf.Len() != 0 {
		t.Errorf("after Pull(), Len() = %d, want 0", buf.Len())
	}
}

func TestOutputBuffer_PullEmpty(t *testing.T) {
	buf := NewOutputBuffer()
	msgs := buf.Pull()
	if len(msgs) != 0 {
		t.Errorf("Pull() on empty buffer got %d messages, want 0", len(msgs))
	}
}

func TestOutputBuffer_MaxSizeEviction(t *testing.T) {
	buf := NewOutputBufferWithConfig(3, 1, 4, false, nil)

	for i := 0; i < 5; i++ {
		buf.Put(Message{
			Request:  &types.ParsedRequest{ConnectionID: string(rune('a' + i))},
			Decision: &types.Decision{Action: types.ALLOW},
		})
	}

	if buf.Len() != 3 {
		t.Errorf("Len() = %d, want 3", buf.Len())
	}

	msgs := buf.Pull()
	if msgs[0].Request.ConnectionID != "c" {
		t.Errorf("first message ConnectionID = %q, want c (oldest evicted)", msgs[0].Request.ConnectionID)
	}
}

func TestOutputBuffer_RecordIsAuditOnly(t *testing.T) {
	buf := NewOutputBufferWithConfig(10, 1, 1, true, nil)
	defer buf.Stop()
	buf.Record(Message{
		Request:  &types.ParsedRequest{ConnectionID: "c1"},
		Decision: &types.Decision{Action: types.ALLOW},
	})
	if buf.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", buf.Len())
	}
	time.Sleep(20 * time.Millisecond)
	if buf.SenderLen() != 0 {
		t.Fatalf("Record unexpectedly queued a backend effect: sender len=%d", buf.SenderLen())
	}
}
