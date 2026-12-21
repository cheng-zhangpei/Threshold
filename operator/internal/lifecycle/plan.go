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
	Leader      uint64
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
// 这里传入的参数来自K8S实际状态、CR的spec状态、还有raft的leader传入的view
func Plan(want, count int, ids []uint64, view View, ready map[int]bool, exists map[int]bool) (Step, error) {
	s := Step{IDs: append([]uint64(nil), ids...), Count: count, ExpectedConfVersion: view.ConfVersion}
	// 对于这些数值的校验，我们集群暂时对每一个的raftCluster中的节点数量进行限制
	if want < 3 || want > 9 || want%2 == 0 || count < 3 || count > 9 || len(ids) < count || len(ids) > count+1 {
		return s, fmt.Errorf("invalid staged membership layout")
	}
	members := map[uint64]Member{} // Raft 当前成员：ID → 成员信息
	retired := map[uint64]bool{}   // Raft 已退役的 ID
	known := map[uint64]bool{}     // Operator 在 ids 中记录的 ID
	max := uint64(3)
	// 遍历CR里面记录的id
	for i, id := range ids {
		// 不允许 ID 为 0、重复，且当前实现固定前三个位置对应 1、2、3。通过检查后，把 ID 放入 known，同时更新 max。
		if id == 0 || known[id] || i < 3 && id != uint64(i+1) {
			return s, fmt.Errorf("invalid stored member identity")
		}
		known[id] = true
		if id > max {
			max = id
		}
	}
	// 这里记录max值是为了添加新节点更加简单点
	for _, id := range view.Retired {
		retired[id] = true
		if id > max {
			max = id
		}
	}
	// 拿到现在集群所持有的max节点
	for _, m := range view.Members {
		if !known[m.ID] || members[m.ID].ID != 0 {
			return s, fmt.Errorf("unmanaged or duplicate Raft member %d", m.ID)
		}
		members[m.ID] = m
		if m.ID > max {
			max = m.ID
		}
	}
	// 检查前三个的成员是否还在
	for i := 0; i < 3; i++ {
		m, ok := members[ids[i]]
		if !ok || m.Learner {
			return s, fmt.Errorf("initial voter missing; explicit recovery required")
		}
	}
	// 先收敛已保存的最高序号。用户中途反向修改目标时，先撤销该成员，再减 Pod。
	for i := 3; i < len(ids); i++ {
		m, ok := members[ids[i]]
		// 除了最后一个节点之外剩下的必须是voter，我们的operator是一个个节点加入的
		// 也就是意味着每次我们集群最多只能存在一个learner，这样可以保证集群一直可用
		if i < len(ids)-1 && (!ok || m.Learner) {
			return s, fmt.Errorf("more than one incomplete member transition")
		}
		if i < len(ids)-1 {
			continue
		}
		// 我们现在只处理集群内最高序号的这个成员
		s.Ordinal, s.ID = i, ids[i]
		// 这里是缩容分支
		if i >= want {
			if ok {
				// 这样设计其实也是为了保证集群的可用性，否则可能出现多数派不可用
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
			// raft没有它了，但是statefulset中还有它
			if count > i {
				s.Kind = Ensure
				// 这里就要确保K8S的状态和raft的状态对齐了，将K8S集群的max值就往回减
				s.Count = count - 1
				return s, nil
			}
			// 如果这个i还存在，可能K8S已经在删了，不好说干脆先等等吧
			if exists[i] {
				s.Kind = Wait
				return s, nil
			}
			// 持久化一下，不需要变化了
			s.Kind = Save
			s.IDs = s.IDs[:i]
			return s, nil
		}
		// 这里就是raft不存在的分支了（某种程度也可以称为扩容分支）
		if !ok {
			// id已经退役了
			if retired[ids[i]] { // 缩容后又反向扩容，不复用已移除的 ID。
				// statefulset里面还有旧的位置
				if count > i {
					// 说明raft已经不在了，statefulset也要缩容
					s.Kind = Ensure
					s.Count = count - 1
					return s, nil
				}
				// count已经小下来了（也就是声明改变了）
				// statefulset已经调整过，但是这里还是存在，就说明可能扩容还没有结束
				if exists[i] {
					s.Kind = Wait
					return s, nil
				}
				if max == ^uint64(0) {
					return s, fmt.Errorf("member ID exhausted")
				}
				// 都处理完了，这个时候只要save就好了
				s.IDs[i] = max + 1
				s.Kind = Save
				return s, nil
			}
			// statefulset的声明和pod的实际状态不匹配
			if i >= count && exists[i] {
				s.Kind = Wait
				return s, nil
			}
			// 走到这个位置就是raft里面没有，但是CR里面并没有retire
			// 这个时候就让Raft内部加节点就好了
			s.Kind = Add
			return s, nil
		}
		// raft走得更快了，但是statefulset的状态还没有更新
		if count <= i {
			s.Kind = Ensure
			s.Count = count + 1
			return s, nil
		}
		// 这个membership是在operator里面存，也就是operator可以看这个节点是否追上了CommitIndex
		if m.Learner {
			if !ready[i] || m.Match < view.Commit {
				s.Kind = Wait
			} else {
				s.Kind = Promote
			}
			return s, nil
		}
	}
	// 所以只要是statefulset还没有ready，这里就是要wait
	for i := 0; i < count; i++ {
		if !ready[i] {
			s.Kind = Wait
			return s, nil
		}
	}
	// 已记录的成员没有待处理的加入或移除，当前声明范围内的 Pod 也都 Ready。 这时才考虑要不要开始下一位。

	if count < want {
		if max == ^uint64(0) {
			return s, fmt.Errorf("member ID exhausted")
		}
		// 这里就是want更大，其他的pod也都stand by了，这个时候就在CR持久化的时候预留一个位置
		s.Kind = Save
		s.IDs = append(s.IDs, max+1)
		return s, nil
	}
	// 这个时候集群处于稳定情况不需要动了
	s.Kind = Stable
	return s, nil
}

// Pending 是正常的异步等待，不算失败；控制器短间隔重新观察，不指数退避或忙循环。
type Pending struct{ Stage string }

func (p Pending) Error() string               { return "成员协调等待: " + p.Stage }
func (p Pending) RequeueAfter() time.Duration { return 2 * time.Second }
