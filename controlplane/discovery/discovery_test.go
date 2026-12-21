package discovery

import (
	"sync"
	"testing"
)

func TestOperatorMapping(t *testing.T) {
	h := NewHub()
	ch, stop := h.Subscribe()
	defer stop()
	slow, cancel := h.Subscribe()
	defer cancel()
	a := Endpoint{1, "threshold-0.threshold-peer:8443"}
	b := Endpoint{2, "127.0.0.2:8443"}
	input := []Endpoint{a, b}
	if err := h.Replace(input); err != nil {
		t.Fatal(err)
	}
	input[0] = b
	first := <-ch
	if first.Version != 1 || len(first.Nodes()) != 2 {
		t.Fatal(first)
	}
	if err := h.Replace([]Endpoint{b, {1, "Threshold-0.threshold-peer:8443"}}); err != nil || len(ch) != 0 {
		t.Fatal("redundant update", err)
	}
	for _, bad := range [][]Endpoint{{a, a}, {a, {2, a.Address}}, {{1, "not/valid:80"}}, {{1, "127.0.0.1:0"}}} {
		if h.Replace(bad) == nil || len(ch) != 0 {
			t.Fatal("invalid mapping published")
		}
	}
	if err := h.Replace([]Endpoint{b}); err != nil {
		t.Fatal(err)
	}
	if s := <-ch; s.Version != 2 || len(s.Nodes()) != 1 {
		t.Fatal(s)
	}
	if err := h.Replace(nil); err != nil {
		t.Fatal(err)
	}
	if s := <-slow; s.Version != 3 || len(s.Nodes()) != 0 {
		t.Fatal(s)
	}
}

func TestSubscriptionRestart(t *testing.T) {
	h := NewHub()
	h.publish(nil)
	ch, stop := h.Subscribe()
	old := <-ch
	stop()
	stop()
	if _, ok := <-ch; ok {
		t.Fatal("subscription not closed")
	}
	newHub := NewHub()
	stream, cancel := newHub.Subscribe()
	defer cancel()
	if len(stream) != 0 {
		t.Fatal("uninitialized snapshot")
	}
	newHub.publish(nil)
	if s := <-stream; s.Version != 1 || s.Epoch == old.Epoch {
		t.Fatal(s)
	}
}

func TestSubscribeWhilePublishing(t *testing.T) {
	h := NewHub()
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			_, cancel := h.Subscribe()
			h.publish([]Endpoint{{ID: uint64(i + 1)}})
			cancel()
		})
	}
	wg.Wait()
}
