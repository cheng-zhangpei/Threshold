package consensus

import (
	"fmt"

	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	"go.etcd.io/raft/v3/raftpb"
)

// TransferLeadership 只启动库的领导权转移，不改变成员配置、不等待网络往返。
// 调用者必须重新查询 Leader 确认结果，不能把 nil 当作转移已经完成。
func (g *Group) TransferLeadership(expectedLeader, target, expectedVersion uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return err
	}
	s := g.raw.Status()
	if s.RaftState != raft.StateLeader || s.ID != expectedLeader {
		return ErrNotLeader
	}
	if target == 0 || target == s.ID {
		return fmt.Errorf("consensus: transfer requires another voter")
	}
	var version uint64
	if err := g.disk.db.View(func(tx *bolt.Tx) error {
		var err error
		version, err = readConfVersion(tx)
		return err
	}); err != nil {
		return g.failLocked(err)
	}
	if version != expectedVersion {
		return ErrConfVersionConflict
	}
	if g.pendingChange || g.applied < s.Commit || len(s.Config.Voters[1]) != 0 {
		return ErrPendingChange
	}
	// 转移不能绕过已提议但尚未提交/应用的成员条目。
	last, err := g.memory.LastIndex()
	if err != nil {
		return g.failLocked(err)
	}
	entries, err := g.memory.Entries(g.applied+1, last+1, ^uint64(0))
	if err != nil {
		return g.failLocked(err)
	}
	for _, entry := range entries {
		if entry.Type == raftpb.EntryConfChange || entry.Type == raftpb.EntryConfChangeV2 {
			return ErrPendingChange
		}
	}
	p, ok := s.Progress[target]
	_, voter := s.Config.Voters[0][target]
	if !ok || !voter || p.IsLearner || !p.RecentActive || p.Match < s.Commit {
		return fmt.Errorf("consensus: transfer target must be an active caught-up voter")
	}
	g.raw.TransferLeader(target)
	return g.readyLocked()
}
