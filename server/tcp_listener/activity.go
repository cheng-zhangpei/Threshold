package tcplistener

import (
	"Threshold/pkg/proto/pb"
	"sync"
	"sync/atomic"
	"time"
)

// 以进程单调时间计秒，避免校时导致时间轮倒转。第 0 秒保留为“从未活跃”。
var activityOrigin = time.Now()

func activityTick() int64 { return 1 + int64(time.Since(activityOrigin)/time.Second) }

const windowSeconds = 10

type activityWheel struct {
	bytes atomic.Uint64
	rate  atomic.Uint64
	mu    sync.Mutex
	slots [windowSeconds]struct {
		tick  int64
		count uint64
	}
}

// 只统计写完的业务载荷。热路径只累加，不读取时钟计算速率，不为每条连接启动计时器。
func (a *activity) forwarded(n int) {
	if a == nil || n <= 0 {
		return
	}
	a.wheel.bytes.Add(uint64(n))
	a.touch(activityTick())
}

// 所有观察者共享同一读数，不因 GetStatus 调用频率不同而改变采样窗口。
func (w *activityWheel) measure(stop <-chan struct{}) {
	last := time.Now()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			now := time.Now()
			w.updateRate(now.Sub(last))
			last = now
		}
	}
}
func (w *activityWheel) updateRate(elapsed time.Duration) {
	if elapsed > 0 {
		w.rate.Store(uint64(float64(w.bytes.Swap(0)) / elapsed.Seconds()))
	}
}

type activity struct {
	wheel *activityWheel
	last  atomic.Int64
}

// 每个连接只属于最后一次有业务数据的秒桶。双向转发在同一秒内只记一次，
// 热路径通常只需一次原子读。复用桶前检查绝对秒数，不需要每连接定时器。
func (a *activity) touch(now int64) {
	if a == nil || a.last.Load() >= now {
		return
	}
	w := a.wheel
	w.mu.Lock()
	defer w.mu.Unlock()
	if a.last.Load() >= now {
		return
	}
	b := &w.slots[now%windowSeconds]
	if b.tick > now {
		return
	} // 一个被长时间抢占的旧事件不能冲掉新一轮
	a.removeLocked()
	if b.tick != now {
		b.tick = now
		b.count = 0
	}
	b.count++
	a.last.Store(now)
}

func (a *activity) removeLocked() {
	old := a.last.Load()
	b := &a.wheel.slots[old%windowSeconds]
	if old != 0 && b.tick == old {
		b.count--
	}
}

// 在两个方向都退出后调用，关闭的连接不再占用活跃名额。
func (a *activity) close() {
	a.wheel.mu.Lock()
	defer a.wheel.mu.Unlock()
	a.removeLocked()
	a.last.Store(0)
}
func (w *activityWheel) countLocked(now int64) (n uint64) {
	for _, b := range w.slots {
		if b.tick > now-windowSeconds && b.tick <= now {
			n += b.count
		}
	}
	return
}

// 统计当前秒及前九秒，不扫描连接表。occupied 包含握手中和空闲的连接。
func (l *Listener) LoadSnapshot() *pb.ListenerLoad {
	l.activity.mu.Lock()
	defer l.activity.mu.Unlock()
	return &pb.ListenerLoad{Capacity: uint64(cap(l.sem)), Occupied: uint64(len(l.sem)), Active_10S: l.activity.countLocked(activityTick()),
		BytesPerSecond: l.activity.rate.Load(), BandwidthBytesPerSecond: l.cfg.BandwidthBytesPerSecond}
}
