package gateway

import (
	"math"
	"math/rand/v2"
	"time"
)

type Policy string

const (
	RoundRobin  Policy = "round-robin"
	LocalP2C    Policy = "local-p2c"
	ResourceP2C Policy = "resource-p2c"
	// 空闲连接仍消耗 FD 和缓冲区。此折算值是实验起点，不是实测资源成本。
	idleWeight = 0.2
)

// 只补偿采样后本地 Open 的正向净增量，避免把整份 Open 与服务端重复相加。
// 这是本机估计，不保证其他客户端不会同时占用剩余名额。
func pressure(l Load, u Usage, base int) (score float64, full bool) {
	extra := uint64(u.Pending + max(0, u.Open-base))
	// 先保护硬容量：即使所有连接都空闲，也不能突破容量上限。
	if l.Occupied >= l.Capacity || extra >= l.Capacity-l.Occupied {
		return 0, true
	}
	conn := (float64(l.Active10s) + idleWeight*float64(l.Occupied-l.Active10s) + float64(extra)) / float64(l.Capacity)
	if l.BandwidthBytesPerSecond == 0 {
		return conn, false
	}
	// 参考带宽只影响偏好，超过预算不等于禁止建连。
	return math.Max(conn, float64(l.BytesPerSecond)/float64(l.BandwidthBytesPerSecond)), false
}

// 在未满的节点中无放回抽两个。任一候选缺少有效采样时，两者统一比较本机计数，
// 避免把未知当成空闲，或将连接条数和归一化压力直接比较。
func (a *Admission) choose(v *view, now time.Time) int {
	if len(v.ids) == 0 {
		return -1
	}
	if a.policy == RoundRobin {
		i := int(a.cursor % uint64(len(v.ids)))
		a.cursor++
		return i
	}
	type candidate struct {
		index, local int
		score        float64
		known        bool
	}
	candidates := make([]candidate, 0, len(v.ids))
	for i, id := range v.ids {
		u := a.usage[id]
		c := candidate{index: i, local: u.Open + u.Pending}
		if a.policy == ResourceP2C {
			if l, ok := v.fresh(id, now); ok {
				score, full := pressure(l, u, v.openAtSample[id])
				if full {
					continue
				}
				c.score, c.known = score, true
			}
		}
		candidates = append(candidates, c)
	}
	n := len(candidates)
	if n == 0 {
		return -1
	}
	i := rand.IntN(n)
	x := candidates[i]
	if n == 1 {
		return x.index
	}
	y := candidates[(i+1+rand.IntN(n-1))%n]
	if x.known && y.known {
		if y.score < x.score {
			return y.index
		}
	} else if y.local < x.local {
		return y.index
	}
	return x.index
}
