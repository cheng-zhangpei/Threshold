package gateway

import (
	"math"
	"testing"
	"time"
)

func TestPressure(t *testing.T) {
	l := Load{Capacity: 100, Occupied: 50, Active10s: 10, BytesPerSecond: 900}
	check := func(u Usage, base int, want float64, full bool) {
		t.Helper()
		got, f := pressure(l, u, base)
		if math.Abs(got-want) > 1e-9 || f != full {
			t.Fatalf("pressure=%v full=%v", got, f)
		}
	}
	check(Usage{Open: 10, Pending: 2}, 8, .22, false)
	check(Usage{Open: 7}, 8, .18, false)
	l.BandwidthBytesPerSecond = 1000
	check(Usage{}, 0, .9, false)
	l.Active10s = 0
	check(Usage{Pending: 50}, 0, 0, true)
}

func TestSnapshotBaseline(t *testing.T) {
	a, _ := NewAdmission(50, 64)
	d := NewDiscovery(a)
	now := time.Now()
	publish := func(at time.Time) {
		d.publish(&view{epoch: "a", ids: []uint64{1}, addresses: []string{"a"}, until: now.Add(time.Minute), loads: map[uint64]Load{1: {Capacity: 100, Occupied: 10, SampledAt: at}}})
	}
	a.usage[1] = Usage{Open: 4}
	publish(now)
	r, _ := a.reserve(d)
	defer r.Release()
	check := func(want float64) {
		t.Helper()
		v := d.current.Load()
		got, _ := pressure(v.loads[1], a.Usage(1), v.openAtSample[1])
		if math.Abs(got-want) > 1e-9 {
			t.Fatalf("pressure=%v want=%v", got, want)
		}
	}
	check(.03)
	r.Established()
	publish(now)
	check(.03)
	publish(now.Add(time.Millisecond))
	check(.02)
}

func TestPolicyChoice(t *testing.T) {
	now := time.Now()
	x := Load{SampledAt: now, Capacity: 100, Occupied: 10, Active10s: 10, BytesPerSecond: 90, BandwidthBytesPerSecond: 100}
	y := Load{SampledAt: now, Capacity: 100, Occupied: 40, Active10s: 40}
	v := &view{ids: []uint64{1, 2}, loads: map[uint64]Load{1: x, 2: y}}
	a, _ := NewAdmission(50, 64)
	a.usage[2] = Usage{Pending: 1}
	check := func(want int) {
		t.Helper()
		for range 20 {
			if i := a.choose(v, now); i != want {
				t.Fatalf("got index %d want %d", i, want)
			}
		}
	}
	check(1)
	x.BandwidthBytesPerSecond = 0
	v.loads[1] = x
	check(0)
	x.Occupied = 100
	v.loads[1] = x
	check(1)
	y.Occupied = 99
	v.loads[2] = y
	check(-1)
	now = now.Add(16 * time.Second)
	check(0)
	now = now.Add(-16 * time.Second)
	a.policy = LocalP2C
	check(0)
	a.policy = RoundRobin
	for i := range 6 {
		if a.choose(v, now) != i%2 {
			t.Fatal("round robin")
		}
	}
}
