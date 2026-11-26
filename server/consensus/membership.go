package consensus

import (
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	"sort"
	"strconv"

	pb "go.etcd.io/raft/v3/raftpb"
)

// The address is a committed transport fact, not a YAML-only hint. Keeping it
// in the same entry as ConfState makes joining peers discoverable after restart.
type membershipContext struct {
	RequestID string `json:"request_id"`
	Endpoint  string `json:"endpoint,omitempty"`
}

func decodeMembershipContext(raw []byte) (membershipContext, error) {
	if len(raw) > 0 && raw[0] == '{' {
		var c membershipContext
		err := json.Unmarshal(raw, &c)
		return c, err
	}
	return membershipContext{RequestID: string(raw)}, nil
}

func memberEndpoint(e pb.Entry) (uint64, string, bool, error) {
	if e.Type != pb.EntryConfChangeV2 {
		return 0, "", false, nil
	}
	var cc pb.ConfChangeV2
	if err := cc.Unmarshal(e.Data); err != nil {
		return 0, "", false, err
	}
	c, err := decodeMembershipContext(cc.Context)
	if err != nil {
		return 0, "", false, err
	}
	if len(cc.Changes) != 1 {
		return 0, "", false, fmt.Errorf("expected one membership change")
	}
	change := cc.Changes[0]
	if change.Type == pb.ConfChangeRemoveNode {
		return change.NodeID, "", true, nil
	}
	if c.Endpoint != "" {
		return change.NodeID, c.Endpoint, false, nil
	}
	return 0, "", false, nil
}

func (g *Group) MemberEndpoint(id uint64) (Resource, error) {
	return g.LocalResource("_member", strconv.FormatUint(id, 10))
}

// MembershipView 一次锁内复制成员和进度，避免把多个独立读拼成不一致的拓扑。
// 只允许 Leader；调用者还必须先完成认证和 quorum barrier，这里不替代线性化读。
type MemberInfo struct {
	ID       uint64
	Learner  bool
	Match    uint64
	Endpoint string
}
type MembershipView struct {
	Leader, Commit, Applied uint64
	ConfVersion             uint64
	Members                 []MemberInfo
	Retired                 []uint64
}

func (g *Group) MembershipView() (MembershipView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return MembershipView{}, err
	}
	s := g.raw.Status()
	if s.RaftState != raft.StateLeader {
		return MembershipView{}, ErrNotLeader
	}
	out := MembershipView{Leader: s.ID, Commit: s.Commit, Applied: g.applied}
	endpoints := map[uint64]string{}
	err := g.disk.db.View(func(tx *bolt.Tx) error {
		var err error
		out.ConfVersion, err = readConfVersion(tx)
		if err != nil {
			return err
		}
		return tx.Bucket(resourceBucket).ForEach(func(k, v []byte) error {
			var key []string
			if err := json.Unmarshal(k, &key); err != nil {
				return err
			}
			if len(key) != 2 || key[0] != "_member" {
				return nil
			}
			id, err := strconv.ParseUint(key[1], 10, 64)
			if err != nil {
				return err
			}
			var r Resource
			if err = json.Unmarshal(v, &r); err != nil {
				return err
			}
			if r.Deleted {
				out.Retired = append(out.Retired, id)
			} else {
				endpoints[id] = string(r.Value)
			}
			return nil
		})
	})
	if err != nil {
		return MembershipView{}, g.failLocked(err)
	}
	for id, p := range s.Progress {
		out.Members = append(out.Members, MemberInfo{ID: id, Learner: p.IsLearner, Match: p.Match, Endpoint: endpoints[id]})
	}
	sort.Slice(out.Members, func(i, j int) bool { return out.Members[i].ID < out.Members[j].ID })
	sort.Slice(out.Retired, func(i, j int) bool { return out.Retired[i] < out.Retired[j] })
	return out, nil
}
