package security

import (
	"testing"
	"time"
)

type heldOperation struct{ entered, release chan struct{} }

func (*heldOperation) Name() string       { return "held-operation" }
func (*heldOperation) Detect([]byte) bool { return true }
func (a *heldOperation) Handle(*ForwardRequest) *ForwardResponse {
	close(a.entered)
	<-a.release
	return &ForwardResponse{Payload: []byte("old")}
}

func TestGenerationReloadWhileOperationInFlight(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	r := rt.(*defaultRuntime)
	defer r.Close()
	a := &heldOperation{make(chan struct{}), make(chan struct{})}
	released := false
	defer func() {
		if !released {
			close(a.release)
		}
	}()
	r.adapters = []Adapter{a}
	old := make(chan *ForwardResponse, 1)
	go func() { old <- r.Process(&ForwardRequest{}) }()
	<-a.entered
	published := make(chan error, 1)
	go func() { published <- r.Reload(RuntimeConfig{}) }()
	select {
	case err := <-published:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("publication blocked by old operation")
	}
	if resp := r.Process(&ForwardRequest{}); resp.Err == nil {
		t.Fatal("new operation used stale adapter")
	}
	close(a.release)
	released = true
	if got := string((<-old).Payload); got != "old" {
		t.Fatalf("old operation: %s", got)
	}
	r.retiring.Wait()
}
