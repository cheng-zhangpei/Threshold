package gateway

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

var ErrQueueFull = errors.New("网关建连等待队列已满")

// Admission 由同一代理进程内的所有 Forward 共享，不按 Agent 或目标拆桶。
// book 只保护选址与记账；等待令牌、DNS、握手都不持有这把锁。
type Admission struct {
	policy   Policy
	cursor   uint64
	book     sync.Mutex
	usage    map[uint64]Usage
	turn     chan struct{}
	waiting  chan struct{}
	interval time.Duration
	next     time.Time // 只有拿到 turn 的协程才能访问
}

type Usage struct{ Pending, Open int }

func NewAdmission(perSecond, queue int) (*Admission, error) {
	return NewAdmissionWithPolicy(perSecond, queue, ResourceP2C)
}

func NewAdmissionWithPolicy(perSecond, queue int, policy Policy) (*Admission, error) {
	if policy != ResourceP2C && policy != LocalP2C && policy != RoundRobin {
		return nil, errors.New("未知网关选址策略")
	}
	if perSecond < 1 || perSecond > 1_000_000_000 || queue < 1 {
		return nil, errors.New("无效建连速率或队列长度")
	}
	return &Admission{policy: policy, usage: make(map[uint64]Usage), turn: make(chan struct{}, 1), waiting: make(chan struct{}, queue),
		interval: time.Duration((int64(time.Second) + int64(perSecond) - 1) / int64(perSecond))}, nil
}

func (a *Admission) Usage(id uint64) Usage {
	a.book.Lock()
	defer a.book.Unlock()
	return a.usage[id]
}

// 有界等待，不另起后台 worker。仅队首等待时钟，调度暂停后也不补发积攒的额度。
func (a *Admission) wait(ctx context.Context) error {
	select {
	case a.waiting <- struct{}{}:
		defer func() { <-a.waiting }()
	default:
		return ErrQueueFull
	}
	select {
	case a.turn <- struct{}{}:
		defer func() { <-a.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if delay := time.Until(a.next); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.next = time.Now().Add(a.interval)
	return nil
}

// 预占从选址开始，协商成功后转为 Open，会话结束后归还。静态单网关使用 ID 0。
type Reservation struct {
	owner      *Admission
	id         uint64
	open, done bool
}

func (r *Reservation) Established() {
	a := r.owner
	a.book.Lock()
	defer a.book.Unlock()
	if r.open || r.done {
		return
	}
	u := a.usage[r.id]
	u.Pending--
	u.Open++
	a.usage[r.id] = u
	r.open = true
}

func (r *Reservation) Release() {
	a := r.owner
	a.book.Lock()
	defer a.book.Unlock()
	if r.done {
		return
	}
	r.done = true
	u := a.usage[r.id]
	if r.open {
		u.Open--
	} else {
		u.Pending--
	}
	if u.Open+u.Pending == 0 {
		delete(a.usage, r.id)
	} else {
		a.usage[r.id] = u
	}
}

// 读取最新快照、比较与预占必须在同一临界区，锁外再做网络操作。
func (a *Admission) reserve(d *Discovery) (*Reservation, string) {
	a.book.Lock()
	defer a.book.Unlock()
	r := &Reservation{owner: a}
	address := ""
	if d != nil {
		v := d.current.Load()
		now := time.Now()
		if v == nil || !now.Before(v.until) {
			return nil, ""
		}
		i := a.choose(v, now)
		if i < 0 {
			return nil, ""
		}
		r.id, address = v.ids[i], v.addresses[i]
	}
	u := a.usage[r.id]
	u.Pending++
	a.usage[r.id] = u
	return r, address
}

// Acquire 返回后调用方必须 defer Release。内部失败由本方法归还，不能让失败
// 的 DNS 或已退役成员永久占用名额。排队和网络协商共享调用方的建连预算。
func (a *Admission) Acquire(ctx context.Context, m Manager, local, target netip.AddrPort) (netip.AddrPort, *Reservation, error) {
	r, addr := a.reserve(m.Discovery)
	if r == nil {
		return netip.AddrPort{}, nil, ErrUnavailable
	}
	var ep netip.AddrPort
	var err error
	if m.Discovery == nil {
		ep, err = m.Pick(local, target)
	} else {
		ep, err = resolveAddress(ctx, addr, local, target)
	}
	if err == nil {
		err = a.wait(ctx)
	}
	if err == nil && m.Discovery != nil {
		latest := m.Discovery.current.Load()
		valid := false
		if latest != nil && time.Now().Before(latest.until) {
			for i, id := range latest.ids {
				if id == r.id && latest.addresses[i] == addr {
					valid = true
					break
				}
			}
		}
		if !valid {
			err = ErrUnavailable
		}
	}
	if err != nil {
		r.Release()
		return netip.AddrPort{}, nil, err
	}
	return ep, r, nil
}
