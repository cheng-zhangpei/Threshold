package consensus

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

// Config is bootstrap-only. Once persisted, membership comes from ConfChange,
// never from edits to Peers. Transport authentication belongs to the embedding
// Node; Step must only receive messages from trusted members of this group.
type Config struct {
	ID            uint64
	GroupID       string
	Path          string
	Peers         []uint64
	ElectionTick  int
	HeartbeatTick int
	SnapshotEvery uint64
}

// Group serializes all RawNode access. Tick/Step/Propose produce messages for an
// external bounded transport via DrainMessages; no callback is invoked under
// the mutex. There is deliberately no implicit goroutine or wall-clock timer,
// allowing exact partition, loss, restart and scheduling tests.
type Group struct {
	mu            sync.Mutex
	cfg           Config
	raw           *raft.RawNode
	memory        *raft.MemoryStorage
	disk          *disk
	applied       uint64
	conf          pb.ConfState
	messages      []pb.Message
	changed       chan struct{}
	stopped       bool
	fatal         error
	pendingChange bool
	reads         map[string]uint64
}

func Open(cfg Config) (*Group, error) {
	if cfg.ID == 0 || cfg.GroupID == "" || cfg.Path == "" {
		return nil, fmt.Errorf("consensus: ID, group ID and path required")
	}
	if cfg.HeartbeatTick == 0 {
		cfg.HeartbeatTick = 1
	}
	if cfg.ElectionTick == 0 {
		cfg.ElectionTick = 10
	}
	if cfg.SnapshotEvery == 0 {
		cfg.SnapshotEvery = 64
	}
	if cfg.HeartbeatTick < 1 || cfg.ElectionTick <= cfg.HeartbeatTick {
		return nil, fmt.Errorf("consensus: invalid tick configuration")
	}
	seen := map[uint64]bool{}
	for _, id := range cfg.Peers {
		if id == 0 || seen[id] {
			return nil, fmt.Errorf("consensus: invalid bootstrap peer")
		}
		seen[id] = true
	}
	d, err := openDisk(cfg.Path, cfg.GroupID, cfg.ID)
	if err != nil {
		return nil, err
	}
	ms, applied, initialized, err := d.load()
	if err != nil {
		d.db.Close()
		return nil, err
	}
	raw, err := raft.NewRawNode(&raft.Config{
		ID: cfg.ID, ElectionTick: cfg.ElectionTick, HeartbeatTick: cfg.HeartbeatTick, Storage: ms, Applied: applied,
		MaxSizePerMsg: MaxCommandBytes, MaxInflightMsgs: 64, MaxUncommittedEntriesSize: 8 * MaxCommandBytes,
		CheckQuorum: true, PreVote: true, DisableProposalForwarding: true,
		// The library's default retains a removed leader until explicit transfer.
		// Our remove API has no separate transfer phase: stop its heartbeats now,
		// otherwise the remaining voters can be prevented from electing forever.
		StepDownOnRemoval: true,
		Logger:            &raft.DefaultLogger{Logger: log.New(os.Stderr, fmt.Sprintf("[raft] node=%d ", cfg.ID), log.LstdFlags)},
	})
	if err != nil {
		d.db.Close()
		return nil, err
	}
	if !initialized && len(cfg.Peers) > 0 {
		if !seen[cfg.ID] {
			d.db.Close()
			return nil, fmt.Errorf("consensus: bootstrap peers must include self; joining learners use empty peers")
		}
		peers := make([]raft.Peer, len(cfg.Peers))
		for i, id := range cfg.Peers {
			peers[i] = raft.Peer{ID: id}
		}
		if err := raw.Bootstrap(peers); err != nil {
			d.db.Close()
			return nil, err
		}
	}
	_, cs, err := ms.InitialState()
	if err != nil {
		d.db.Close()
		return nil, err
	}
	g := &Group{cfg: cfg, raw: raw, memory: ms, disk: d, applied: applied, conf: cs, changed: make(chan struct{}), reads: make(map[string]uint64)}
	if err := g.readyLocked(); err != nil {
		d.db.Close()
		return nil, err
	}
	return g, nil
}

func (g *Group) checkLocked() error {
	if g.fatal != nil {
		return g.fatal
	}
	if g.stopped {
		return ErrStopped
	}
	return nil
}

func (g *Group) notifyLocked() { close(g.changed); g.changed = make(chan struct{}) }

// A disk failure is terminal. Continuing after an unpersisted vote/log write
// could violate Raft safety; the embedding Node must stop serving this replica.
func (g *Group) failLocked(err error) error {
	g.fatal = fmt.Errorf("consensus storage/apply failure: %w", err)
	g.messages = nil
	g.notifyLocked()
	return g.fatal
}

func (g *Group) readyLocked() error {
	for g.raw.HasReady() {
		rd := g.raw.Ready()
		if err := g.disk.saveReady(rd); err != nil {
			return g.failLocked(err)
		}
		if !raft.IsEmptySnap(rd.Snapshot) {
			if err := g.memory.ApplySnapshot(rd.Snapshot); err != nil {
				return g.failLocked(err)
			}
			g.applied = rd.Snapshot.Metadata.Index
			g.conf = rd.Snapshot.Metadata.ConfState
		}
		if !raft.IsEmptyHardState(rd.HardState) {
			if err := g.memory.SetHardState(rd.HardState); err != nil {
				return g.failLocked(err)
			}
		}
		if err := g.memory.Append(rd.Entries); err != nil {
			return g.failLocked(err)
		}
		membershipChanged := false
		for _, entry := range rd.CommittedEntries {
			var cs *pb.ConfState
			var command *Command
			var requestID string
			switch entry.Type {
			case pb.EntryNormal:
				if len(entry.Data) > 0 {
					command = &Command{}
					if err := json.Unmarshal(entry.Data, command); err != nil {
						return g.failLocked(err)
					}
				}
			case pb.EntryConfChange:
				var cc pb.ConfChange
				if err := cc.Unmarshal(entry.Data); err != nil {
					return g.failLocked(err)
				}
				cs = g.raw.ApplyConfChange(cc)
			case pb.EntryConfChangeV2:
				var cc pb.ConfChangeV2
				if err := cc.Unmarshal(entry.Data); err != nil {
					return g.failLocked(err)
				}
				cs = g.raw.ApplyConfChange(cc)
				context, err := decodeMembershipContext(cc.Context)
				if err != nil {
					return g.failLocked(err)
				}
				requestID = context.RequestID
				g.pendingChange = false
			default:
				return g.failLocked(fmt.Errorf("unknown entry type"))
			}
			if err := g.disk.apply(entry, cs, requestID, command); err != nil {
				return g.failLocked(err)
			}
			g.applied = entry.Index
			if cs != nil {
				g.conf = *cs
				membershipChanged = true
			}
		}
		// Marshal/unmarshal detaches outgoing slices from RawNode's mutable log.
		for _, m := range rd.Messages {
			raw, err := m.Marshal()
			if err != nil {
				return g.failLocked(err)
			}
			var owned pb.Message
			if err := owned.Unmarshal(raw); err != nil {
				return g.failLocked(err)
			}
			g.messages = append(g.messages, owned)
		}
		g.raw.Advance(rd)
		for _, read := range rd.ReadStates {
			if _, pending := g.reads[string(read.RequestCtx)]; pending {
				g.reads[string(read.RequestCtx)] = read.Index
			}
		}
		g.notifyLocked()
		if err := g.snapshotLocked(membershipChanged); err != nil {
			return g.failLocked(err)
		}
	}
	return nil
}

// snapshotLocked creates an in-memory transport snapshot from durable state.
// The durable state and applied term are already an atomic checkpoint. After
// memory compaction we can safely remove the disk prefix, retaining crash tails.
func (g *Group) snapshotLocked(membershipChanged bool) error {
	snap, err := g.memory.Snapshot()
	if err != nil {
		return err
	}
	// A fresh learner may need a snapshot immediately (especially after a
	// leader restart compacted the prefix). Raft refuses a snapshot whose
	// ConfState excludes the recipient; an old checkpoint plus a later add
	// entry cannot bootstrap that learner. Publish an atomic state/ConfState
	// checkpoint after EVERY applied membership change, not just at cadence.
	if !membershipChanged && g.applied-snap.Metadata.Index < g.cfg.SnapshotEvery {
		return nil
	}
	var data []byte
	err = g.disk.db.View(func(tx *bolt.Tx) error { var e error; data, e = capture(tx); return e })
	if err != nil {
		return err
	}
	if _, err := g.memory.CreateSnapshot(g.applied, &g.conf, data); err != nil {
		return err
	}
	if err := g.memory.Compact(g.applied); err != nil {
		return err
	}
	return g.disk.compact(g.applied)
}

func (g *Group) Tick() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return err
	}
	g.raw.Tick()
	return g.readyLocked()
}

func (g *Group) Campaign() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return err
	}
	if err := g.raw.Campaign(); err != nil {
		return err
	}
	return g.readyLocked()
}

func (g *Group) Step(message pb.Message) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return err
	}
	if message.To != g.cfg.ID {
		return fmt.Errorf("consensus: wrong message destination")
	}
	if err := g.raw.Step(message); err != nil {
		return err
	}
	return g.readyLocked()
}

func (g *Group) DrainMessages() []pb.Message {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := g.messages
	g.messages = nil
	return m
}

// ReportDelivery lets a transport move failed peers back into probing mode and
// complete snapshot transfer bookkeeping. It must be called after I/O, outside
// the Group mutex. Ordinary successful messages need no acknowledgement here.
func (g *Group) ReportDelivery(to uint64, snapshot, success bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return err
	}
	if snapshot {
		status := raft.SnapshotFailure
		if success {
			status = raft.SnapshotFinish
		}
		g.raw.ReportSnapshot(to, status)
	} else if !success {
		g.raw.ReportUnreachable(to)
	}
	return g.readyLocked()
}

func (g *Group) Status() (raft.BasicStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return raft.BasicStatus{}, err
	}
	return g.raw.BasicStatus(), nil
}

func (g *Group) IsMember() bool {
	return g.HasMember(g.cfg.ID)
}

func (g *Group) HasMember(id uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.checkLocked() != nil {
		return false
	}
	s := g.raw.Status()
	_, voter := s.Config.Voters.IDs()[id]
	_, learner := s.Config.Learners[id]
	return voter || learner
}

// LocalResource is explicitly NOT a linearizable read. It is useful for local
// materialization/tests, not authorization on a partitioned follower. A Node
// integration needs a ReadIndex barrier or a fail-closed serving gate.
func (g *Group) LocalResource(kind, key string) (Resource, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return Resource{}, err
	}
	var r Resource
	err := g.disk.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(resourceBucket).Get(resourceKey(kind, key))
		if raw == nil {
			return nil
		}
		return json.Unmarshal(raw, &r)
	})
	if err != nil {
		return Resource{}, g.failLocked(err)
	}
	return r, err
}

// LocalSnapshot copies a consistent committed state for local materialization.
// It is not a quorum read: callers must obtain a Barrier before serving policy.
func (g *Group) LocalSnapshot() (uint64, map[string]map[string]Resource, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return 0, nil, err
	}
	out := map[string]map[string]Resource{}
	err := g.disk.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(resourceBucket).ForEach(func(k, v []byte) error {
			var key []string
			var value Resource
			if err := json.Unmarshal(k, &key); err != nil {
				return err
			}
			if len(key) != 2 {
				return fmt.Errorf("invalid resource key")
			}
			if err := json.Unmarshal(v, &value); err != nil {
				return err
			}
			if out[key[0]] == nil {
				out[key[0]] = map[string]Resource{}
			}
			out[key[0]][key[1]] = value
			return nil
		})
	})
	if err != nil {
		return 0, nil, g.failLocked(err)
	}
	return g.applied, out, nil
}

// ReadResource uses a quorum-confirmed ReadIndex, then waits for local apply.
// Merely remembering a leader ID or a cached epoch is not a freshness proof.
// Leader-only management reads keep forwarding and authentication at Node.
func (g *Group) ReadResource(ctx context.Context, kind, key string) (Resource, error) {
	if err := ctx.Err(); err != nil {
		return Resource{}, err
	}
	id := uuid.NewString()
	g.mu.Lock()
	if err := g.checkLocked(); err != nil {
		g.mu.Unlock()
		return Resource{}, err
	}
	if g.raw.BasicStatus().RaftState != raft.StateLeader {
		g.mu.Unlock()
		return Resource{}, ErrNotLeader
	}
	if len(g.reads) >= 1024 {
		g.mu.Unlock()
		return Resource{}, fmt.Errorf("consensus: pending read budget exhausted")
	}
	g.reads[id] = 0
	g.raw.ReadIndex([]byte(id))
	err := g.readyLocked()
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.reads, id); g.mu.Unlock() }()
	if err != nil {
		return Resource{}, err
	}
	for {
		g.mu.Lock()
		if err := g.checkLocked(); err != nil {
			g.mu.Unlock()
			return Resource{}, err
		}
		if index := g.reads[id]; index > 0 && g.applied >= index {
			var r Resource
			err := g.disk.db.View(func(tx *bolt.Tx) error {
				raw := tx.Bucket(resourceBucket).Get(resourceKey(kind, key))
				if raw == nil {
					return nil
				}
				return json.Unmarshal(raw, &r)
			})
			if err != nil {
				err = g.failLocked(err)
			}
			g.mu.Unlock()
			return r, err
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return Resource{}, ctx.Err()
		case <-changed:
		}
	}
}

func (g *Group) receiptLocked(id string) (Result, bool, error) {
	var r Result
	var found bool
	err := g.disk.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(receiptBucket).Get([]byte(id))
		if raw == nil {
			return nil
		}
		found = true
		return json.Unmarshal(raw, &r)
	})
	if err != nil {
		return Result{}, false, g.failLocked(err)
	}
	return r, found, err
}

func (g *Group) Receipt(id string) (Result, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(); err != nil {
		return Result{}, false, err
	}
	return g.receiptLocked("command:" + id)
}

func (g *Group) wait(ctx context.Context, id, hash string) (Result, error) {
	for {
		g.mu.Lock()
		if err := g.checkLocked(); err != nil {
			g.mu.Unlock()
			return Result{}, err
		}
		r, found, err := g.receiptLocked(id)
		changed := g.changed
		g.mu.Unlock()
		if err != nil {
			return Result{}, err
		}
		if found {
			if r.Digest != hash {
				return Result{}, fmt.Errorf("consensus: request ID reused with different payload")
			}
			return r, nil
		}
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-changed:
		}
	}
}

func (g *Group) Propose(ctx context.Context, c Command) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := c.validate(); err != nil {
		return Result{}, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return Result{}, err
	}
	if len(raw) > MaxCommandBytes {
		return Result{}, fmt.Errorf("consensus: command exceeds size budget")
	}
	g.mu.Lock()
	if err := g.checkLocked(); err != nil {
		g.mu.Unlock()
		return Result{}, err
	}
	if r, found, err := g.receiptLocked("command:" + c.RequestID); err != nil || found {
		g.mu.Unlock()
		if err != nil {
			return Result{}, err
		}
		if r.Digest != digest(raw) {
			return Result{}, fmt.Errorf("consensus: request ID reused with different payload")
		}
		return r, nil
	}
	// 这里现拦截一层，不要让不是leader的往下走
	if g.raw.BasicStatus().RaftState != raft.StateLeader {
		g.mu.Unlock()
		return Result{}, ErrNotLeader
	}
	// 这就是msg传递的核心了，前面都是编码的问题
	err = g.raw.Propose(raw)
	if err == nil {
		err = g.readyLocked()
	}
	g.mu.Unlock()
	if err != nil {
		return Result{}, err
	}
	return g.wait(ctx, "command:"+c.RequestID, digest(raw))
}

// ChangeMember performs ONE safe ConfChangeV2 at a time. New replicas first join
// as learners; promotion is permitted only after their match index reaches the
// leader's committed index. Removing members still needs the OLD quorum.
func (g *Group) ChangeMember(ctx context.Context, requestID string, kind pb.ConfChangeType, id uint64, endpoint ...string) (Result, error) {
	return g.changeMember(ctx, requestID, kind, id, nil, endpoint...)
}

// ChangeMemberAt 将成员版本检查与提议放在同一把锁内。回执先于版本检查，
// 因此成功后的重试仍返回原结果；expected 不属于动作摘要，重读版本不改变动作身份。
func (g *Group) ChangeMemberAt(ctx context.Context, requestID string, kind pb.ConfChangeType, id uint64, expected uint64, endpoint ...string) (Result, error) {
	return g.changeMember(ctx, requestID, kind, id, &expected, endpoint...)
}

func (g *Group) changeMember(ctx context.Context, requestID string, kind pb.ConfChangeType, id uint64, expected *uint64, endpoint ...string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if id == 0 || len(requestID) == 0 || len(requestID) > 128 {
		return Result{}, fmt.Errorf("consensus: member ID/request ID required")
	}
	if kind != pb.ConfChangeAddLearnerNode && kind != pb.ConfChangeAddNode && kind != pb.ConfChangeRemoveNode {
		return Result{}, fmt.Errorf("consensus: unsupported membership change")
	}
	cc := pb.ConfChangeV2{Changes: []pb.ConfChangeSingle{{Type: kind, NodeID: id}}, Context: []byte(requestID)}
	changeContext := membershipContext{RequestID: requestID}
	if len(endpoint) > 0 && endpoint[0] != "" {
		if kind != pb.ConfChangeAddLearnerNode {
			return Result{}, fmt.Errorf("endpoint only allowed for new learner")
		}
		if len(endpoint[0]) > 1024 {
			return Result{}, fmt.Errorf("peer endpoint too long")
		}
		changeContext.Endpoint = endpoint[0]
	}
	cc.Context, _ = json.Marshal(changeContext)
	raw, err := cc.Marshal()
	if err != nil {
		return Result{}, err
	}
	g.mu.Lock()
	if err := g.checkLocked(); err != nil {
		g.mu.Unlock()
		return Result{}, err
	}
	if r, found, err := g.receiptLocked("membership:" + requestID); err != nil || found {
		g.mu.Unlock()
		if err != nil {
			return Result{}, err
		}
		if r.Digest != digest(raw) {
			return Result{}, fmt.Errorf("consensus: membership request ID reused")
		}
		return r, nil
	}
	status := g.raw.Status()
	if status.RaftState != raft.StateLeader {
		g.mu.Unlock()
		return Result{}, ErrNotLeader
	}
	if g.pendingChange {
		g.mu.Unlock()
		return Result{}, ErrPendingChange
	}
	// Recover the gate from durable/unapplied log entries after leadership
	// changes or restart; an in-memory boolean alone is not sufficient.
	last, err := g.memory.LastIndex()
	if err != nil {
		g.mu.Unlock()
		return Result{}, err
	}
	if last > g.applied {
		entries, err := g.memory.Entries(g.applied+1, last+1, ^uint64(0))
		if err != nil {
			g.mu.Unlock()
			return Result{}, err
		}
		for _, entry := range entries {
			if entry.Type == pb.EntryConfChange || entry.Type == pb.EntryConfChangeV2 {
				g.mu.Unlock()
				return Result{}, ErrPendingChange
			}
		}
	}
	progress, exists := status.Progress[id]
	if expected != nil {
		var current uint64
		err := g.disk.db.View(func(tx *bolt.Tx) error {
			var err error
			current, err = readConfVersion(tx)
			return err
		})
		if err != nil {
			err = g.failLocked(err)
			g.mu.Unlock()
			return Result{}, err
		}
		if current != *expected {
			g.mu.Unlock()
			return Result{}, fmt.Errorf("%w: expected=%d current=%d", ErrConfVersionConflict, *expected, current)
		}
	}
	switch kind {
	case pb.ConfChangeAddLearnerNode:
		var retired bool
		if err := g.disk.db.View(func(tx *bolt.Tx) error {
			raw := tx.Bucket(resourceBucket).Get(resourceKey("_member", fmt.Sprint(id)))
			if raw == nil {
				return nil
			}
			var r Resource
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			retired = r.Deleted
			return nil
		}); err != nil {
			err = g.failLocked(err)
			g.mu.Unlock()
			return Result{}, err
		}
		if retired {
			g.mu.Unlock()
			return Result{}, fmt.Errorf("consensus: retired member IDs must never be reused")
		}
		if exists {
			g.mu.Unlock()
			return Result{}, fmt.Errorf("consensus: member already exists")
		}
	case pb.ConfChangeAddNode:
		if !exists || !progress.IsLearner || progress.Match < status.Commit {
			g.mu.Unlock()
			return Result{}, fmt.Errorf("consensus: promotion requires a caught-up learner")
		}
	case pb.ConfChangeRemoveNode:
		if !exists || len(status.Config.Voters.IDs()) == 1 && !progress.IsLearner {
			g.mu.Unlock()
			return Result{}, fmt.Errorf("consensus: missing member or last voter")
		}
	}
	g.pendingChange = true
	// 前面处理了非常多的边界情况，这里才是真正进入rawNode
	err = g.raw.ProposeConfChange(cc)
	if err == nil {
		err = g.readyLocked()
	} else {
		g.pendingChange = false
	}
	g.mu.Unlock()
	if err != nil {
		return Result{}, err
	}
	return g.wait(ctx, "membership:"+requestID, digest(raw))
}

func (g *Group) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return nil
	}
	g.stopped = true
	g.messages = nil
	g.notifyLocked()
	return g.disk.db.Close()
}
