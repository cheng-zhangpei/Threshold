package tcplistener

import (
	"sync"
	"testing"
	"time"
)

func TestThroughputWindow(t *testing.T) {
	l := &Listener{cfg: Config{BandwidthBytesPerSecond: 1000}, sem: make(chan struct{}, 3)}
	a := &activity{wheel: &l.activity}
	a.forwarded(1200)
	a.forwarded(800)
	a.close()
	l.activity.updateRate(5 * time.Second)
	for range 2 {
		v := l.LoadSnapshot()
		if v.BytesPerSecond != 400 || v.BandwidthBytesPerSecond != 1000 || v.Active_10S != 0 {
			t.Fatal(v)
		}
	}
	l.activity.updateRate(time.Second)
	if l.LoadSnapshot().BytesPerSecond != 0 {
		t.Fatal("stale traffic")
	}
}

func TestActivityWheel(t *testing.T) {
	var w activityWheel
	a, b := &activity{wheel: &w}, &activity{wheel: &w}
	check := func(tick int64, want uint64) {
		t.Helper()
		if n := w.countLocked(tick); n != want {
			t.Fatalf("tick %d: got %d want %d", tick, n, want)
		}
	}
	var wg sync.WaitGroup
	for range 100 {
		wg.Add(1)
		go func() { defer wg.Done(); a.touch(1) }()
	}
	wg.Wait()
	check(1, 1)
	b.touch(2)
	a.touch(3)
	a.touch(2)
	check(11, 2)
	check(12, 1)
	a.touch(12)
	b.close() // 旧桶已经被 a 复用，不能扣掉 a
	check(12, 1)
	check(22, 0)
	a.touch(32)
	check(32, 1)
	a.close()
	check(32, 0)
}
func TestListenerLoad(t *testing.T) {
	l := &Listener{sem: make(chan struct{}, 3)}
	l.sem <- struct{}{}
	l.sem <- struct{}{}
	a := &activity{wheel: &l.activity}
	a.touch(activityTick())
	v := l.LoadSnapshot()
	if v.Capacity != 3 || v.Occupied != 2 || v.Active_10S != 1 {
		t.Fatal(v)
	}
}
