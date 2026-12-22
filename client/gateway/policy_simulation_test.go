package gateway

import (
	"testing"
	"time"
)

// 只比较同一份背景负载下新连接的去向，不测吞吐量、不把模拟样本当成实测。
// 每批同时保留 30 个预占，批末全部归还。每批开始时三个策略看到的状态一致。
func TestPolicySimulation(t *testing.T) {
	for _, policy := range []Policy{RoundRobin, LocalP2C, ResourceP2C} {
		t.Run(string(policy), func(t *testing.T) {
			a, err := NewAdmissionWithPolicy(50, 64, policy)
			if err != nil {
				t.Fatal(err)
			}
			d := NewDiscovery(a)
			now := time.Now()
			v := &view{ids: []uint64{1, 2, 3}, addresses: []string{"a", "b", "c"}, until: now.Add(time.Minute), loads: map[uint64]Load{}}
			for i, id := range v.ids {
				n := []uint64{80, 20, 10}[i]
				v.loads[id] = Load{Capacity: 100, Occupied: n, Active10s: n, SampledAt: now,
					BytesPerSecond: []uint64{0, 0, 900}[i], BandwidthBytesPerSecond: 1000}
			}
			d.publish(v)
			var counts [3]int
			for range 100 {
				var batch [30]*Reservation
				for i := range batch {
					r, _ := a.reserve(d)
					if r == nil {
						t.Fatal("unexpected rejection")
					}
					counts[r.id-1]++
					batch[i] = r
				}
				for _, r := range batch {
					r.Release()
				}
			}
			t.Logf("3000 selections: A=%d B=%d C=%d", counts[0], counts[1], counts[2])
			if len(a.usage) != 0 {
				t.Fatal("leaked reservations")
			}
			if policy == RoundRobin && counts != [3]int{1000, 1000, 1000} {
				t.Fatal(counts)
			}
			// B 最多新增 30 条连接，压力始终低于 A、C；A 在第 10 次预占后已达
			// 90% 压力，此时和 C 平局，不能断言 C 永远不被选中。
			if policy == ResourceP2C && counts[1] <= counts[0]+counts[2] {
				t.Fatal(counts)
			}
		})
	}
}
