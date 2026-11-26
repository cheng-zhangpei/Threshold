// Package lifecycle 协调两个独立控制循环：Raft 成员关系与 Kubernetes 工作负载。
// 不把 ConfChange 塞进 Writer；每轮根据新观察只选择一个步骤，不循环执行整次扩容。
package lifecycle

import (
	"fmt"
	"time"
)

type Member struct {
	ID       uint64
	Learner  bool
	Match    uint64
	Endpoint string
}
type View struct {
	ConfVersion uint64
	Commit      uint64
	Members     []Member
	Retired     []uint64
}
type Step struct {
	ExpectedConfVersion uint64
	Kind                string
	Count               int
	IDs                 []uint64
	ID                  uint64
	Ordinal             int
}

const (
	Wait    = "wait"
	Save    = "save-layout"
	Ensure  = "ensure-resources"
	Add     = "add-learner"
	Promote = "promote"
	Remove  = "remove"
	Stable  = "stable"
)

// Plan 不做 I/O。ids 来自持久化 status，count 来自 StatefulSet，view 来自 Leader。
// 因此某个 RPC 成功但响应丢失时，下轮看成员实际状态，不重新猜测执行结果。
func Plan(want, count int, ids []uint64, view View, ready map[int]bool, exists map[int]bool) (Step, error) {
	s := Step{IDs: append([]uint64(nil), ids...), Count: count, ExpectedConfVersion: view.ConfVersion}
	if want < 3 || want > 9 || want%2 == 0 || count < 3 || count > 9 || len(ids) < count || len(ids) > count+1 {
		return s, fmt.Errorf("invalid staged membership layout")
	}
	members := map[uint64]Member{}
	retired := map[uint64]bool{}
	known := map[uint64]bool{}
	max := uint64(3)
	for i, id := range ids {
		if id == 0 || known[id] || i < 3 && id != uint64(i+1) {
			return s, fmt.Errorf("invalid stored member identity")
		}
		known[id] = true
		if id > max {
			max = id
		}
	}
	for _, id := range view.Retired {
		retired[id] = true
		if id > max {
			max = id
		}
	}
	for _, m := range view.Members {
		if !known[m.ID] || members[m.ID].ID != 0 {
			return s, fmt.Errorf("unmanaged or duplicate Raft member %d", m.ID)
		}
		members[m.ID] = m
		if m.ID > max {
			max = m.ID
		}
	}
	for i := 0; i < 3; i++ {
		m, ok := members[ids[i]]
		if !ok || m.Learner {
			return s, fmt.Errorf("initial voter missing; explicit recovery required")
		}
	}
	// 先收敛已保存的最高序号。用户中途反向修改目标时，先撤销该成员，再减 Pod。
	for i := 3; i < len(ids); i++ {
		m, ok := members[ids[i]]
		if i < len(ids)-1 && (!ok || m.Learner) {
			return s, fmt.Errorf("more than one incomplete member transition")
		}
		if i < len(ids)-1 {
			continue
		}
		s.Ordinal, s.ID = i, ids[i]
		if i >= want {
			if ok {
				// 多数派确认只能证明本次提交成功，不代表移除后仍有可用多数派。
				// 首版保守要求全部保留 Pod Ready，再移除最高序号，避免移除
				// 恰好还在线的节点，把剩余集群推入无法选主/提交的状态。
				for keep := 0; keep < i; keep++ {
					if !ready[keep] {
						s.Kind = Wait
						return s, nil
					}
				}
				s.Kind = Remove
				return s, nil
			}
			if !retired[ids[i]] { // 尚未提交 add 的持久化计划，可以直接取消。
				if i < count {
					return s, fmt.Errorf("Pod exists without committed member")
				}
			}
			if count > i {
				s.Kind = Ensure
				s.Count = count - 1
				return s, nil
			}
			if exists[i] {
				s.Kind = Wait
				return s, nil
			}
			s.Kind = Save
			s.IDs = s.IDs[:i]
			return s, nil
		}
		if !ok {
			if retired[ids[i]] { // 缩容后又反向扩容，不复用已移除的 ID。
				if count > i {
					s.Kind = Ensure
					s.Count = count - 1
					return s, nil
				}
				if exists[i] {
					s.Kind = Wait
					return s, nil
				}
				if max == ^uint64(0) {
					return s, fmt.Errorf("member ID exhausted")
				}
				s.IDs[i] = max + 1
				s.Kind = Save
				return s, nil
			}
			if i >= count && exists[i] {
				s.Kind = Wait
				return s, nil
			}
			s.Kind = Add
			return s, nil
		}
		if count <= i {
			s.Kind = Ensure
			s.Count = count + 1
			return s, nil
		}
		if m.Learner {
			if !ready[i] || m.Match < view.Commit {
				s.Kind = Wait
			} else {
				s.Kind = Promote
			}
			return s, nil
		}
	}
	for i := 0; i < count; i++ {
		if !ready[i] {
			s.Kind = Wait
			return s, nil
		}
	}
	if count < want {
		if max == ^uint64(0) {
			return s, fmt.Errorf("member ID exhausted")
		}
		s.Kind = Save
		s.IDs = append(s.IDs, max+1)
		return s, nil
	}
	s.Kind = Stable
	return s, nil
}

// Pending 是正常的异步等待，不算失败；控制器短间隔重新观察，不指数退避或忙循环。
type Pending struct{ Stage string }

func (p Pending) Error() string               { return "成员协调等待: " + p.Stage }
func (p Pending) RequeueAfter() time.Duration { return 2 * time.Second }
