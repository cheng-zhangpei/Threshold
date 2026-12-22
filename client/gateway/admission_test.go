package gateway

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestReserveConcurrent(t *testing.T) {
	a, _ := NewAdmission(50, 64)
	v := &view{ids: []uint64{8, 9}, addresses: []string{"a", "b"}}
	v.until = time.Now().Add(time.Minute)
	d := NewDiscovery(a)
	d.publish(v)
	var wg sync.WaitGroup
	rs := make([]*Reservation, 100)
	for i := range rs {
		wg.Add(1)
		go func() { defer wg.Done(); rs[i], _ = a.reserve(d) }()
	}
	wg.Wait()
	for _, id := range v.ids {
		if a.Usage(id) != (Usage{Pending: 50}) {
			t.Fatal(a.Usage(id))
		}
	}
	for _, r := range rs {
		r.Established()
		r.Established()
	}
	for _, id := range v.ids {
		if a.Usage(id) != (Usage{Open: 50}) {
			t.Fatal(a.Usage(id))
		}
	}
	for _, r := range rs {
		r.Release()
		r.Release()
	}
	if len(a.usage) != 0 {
		t.Fatal(a.usage)
	}
}

func TestDialSpacing(t *testing.T) {
	a, _ := NewAdmission(40, 8)
	start := time.Now()
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.wait(t.Context()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if time.Since(start) < 100*time.Millisecond {
		t.Fatal("burst bypassed pacing")
	}
}

func TestQueueCancellationAndRetirement(t *testing.T) {
	a, _ := NewAdmission(50, 1)
	m := Manager{Discovery: new(Discovery)}
	publish := func(id uint64) {
		m.Discovery.current.Store(&view{ids: []uint64{id}, addresses: []string{"127.0.0.1:8443"}, until: time.Now().Add(time.Minute)})
	}
	publish(8)
	acq := func(ctx context.Context) error {
		_, r, err := a.Acquire(ctx, m, netip.AddrPort{}, netip.AddrPort{})
		if r != nil {
			r.Release()
		}
		return err
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.turn <- struct{}{}
	result := make(chan error, 1)
	enqueue := func() {
		go func() { result <- acq(ctx) }()
		for until := time.Now().Add(time.Second); len(a.waiting) == 0; {
			if time.Now().After(until) {
				t.Fatal("not queued")
			}
			time.Sleep(time.Millisecond)
		}
	}
	enqueue()
	if !errors.Is(acq(ctx), ErrQueueFull) || a.Usage(8).Pending != 1 {
		t.Fatal("queue full did not release reservation")
	}
	cancel()
	if !errors.Is(<-result, context.Canceled) || a.Usage(8) != (Usage{}) {
		t.Fatal("cancel leaked reservation")
	}
	ctx = t.Context()
	enqueue()
	publish(9)
	<-a.turn
	if !errors.Is(<-result, ErrUnavailable) || a.Usage(8) != (Usage{}) {
		t.Fatal("retired ID allowed")
	}
	if err := acq(ctx); err != nil {
		t.Fatal(err)
	}
}
