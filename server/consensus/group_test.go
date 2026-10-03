package consensus

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

// network is a controllable transport, NOT a mocked Raft implementation. Every
// replica runs the real library and has its own durable Bolt file. Partitioned
// traffic is dropped, never buffered to be magically delivered after recovery.
type network struct {
	t         *testing.T
	mu        sync.Mutex
	nodes     map[uint64]*Group
	configs   map[uint64]Config
	isolated  map[uint64]bool
	snapshots int
}

func newNetwork(t *testing.T) *network {
	n := &network{t: t, nodes: map[uint64]*Group{}, configs: map[uint64]Config{}, isolated: map[uint64]bool{}}
	dir := t.TempDir()
	for _, id := range []uint64{1, 2, 3} {
		cfg := Config{ID: id, GroupID: "gateway", Path: filepath.Join(dir, fmt.Sprint(id)+".db"), Peers: []uint64{1, 2, 3}, SnapshotEvery: 8}
		g, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		n.nodes[id] = g
		n.configs[id] = cfg
	}
	t.Cleanup(func() {
		for _, g := range n.nodes {
			g.Close()
		}
	})
	if err := n.nodes[1].Campaign(); err != nil {
		t.Fatal(err)
	}
	n.pump()
	if n.leader(0) != 1 {
		t.Fatal("failed to elect initial leader")
	}
	return n
}

func (n *network) pumpLocked() {
	for round := 0; round < 1000; round++ {
		count := 0
		for _, id := range []uint64{1, 2, 3, 4} {
			g := n.nodes[id]
			if g == nil {
				continue
			}
			for _, m := range g.DrainMessages() {
				count++
				dest := n.nodes[m.To]
				if dest == nil || n.isolated[id] || n.isolated[m.To] {
					if err := g.ReportDelivery(m.To, m.Type == pb.MsgSnap, false); err != nil {
						n.t.Error(err)
					}
					continue
				}
				err := dest.Step(m)
				if err != nil && !errors.Is(err, raft.ErrStepPeerNotFound) {
					n.t.Errorf("%d -> %d: %v", id, m.To, err)
				}
				if m.Type == pb.MsgSnap {
					n.snapshots++
					if err := g.ReportDelivery(m.To, true, err == nil); err != nil {
						n.t.Error(err)
					}
				}
			}
		}
		if count == 0 {
			return
		}
	}
	n.t.Error("transport did not quiesce")
}

func (n *network) pump() { n.mu.Lock(); defer n.mu.Unlock(); n.pumpLocked() }
func (n *network) tick(times int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := 0; i < times; i++ {
		for _, g := range n.nodes {
			if err := g.Tick(); err != nil {
				n.t.Error(err)
			}
		}
		n.pumpLocked()
	}
}
func (n *network) isolate(id uint64, on bool) { n.mu.Lock(); n.isolated[id] = on; n.mu.Unlock() }
func (n *network) leader(exclude uint64) uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, g := range n.nodes {
		if id == exclude {
			continue
		}
		status, err := g.Status()
		if err == nil && status.RaftState == raft.StateLeader {
			return id
		}
	}
	return 0
}
func (n *network) drive(fn func() (Result, error)) (Result, error) {
	type answer struct {
		r   Result
		err error
	}
	done := make(chan answer, 1)
	go func() { r, err := fn(); done <- answer{r, err} }()
	deadline := time.After(3 * time.Second)
	for {
		n.pump()
		select {
		case a := <-done:
			n.pump()
			return a.r, a.err
		case <-deadline:
			n.t.Fatal("proposal did not finish")
			return Result{}, nil
		case <-time.After(time.Millisecond):
		}
	}
}
func (n *network) propose(leader uint64, c Command) Result {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := n.drive(func() (Result, error) { return n.nodes[leader].Propose(ctx, c) })
	if err != nil {
		n.t.Fatal(err)
	}
	return r
}
func command(id, key string, version uint64) Command {
	return Command{RequestID: id, Resource: "fingerprint", Key: key, ExpectedVersion: version, Value: []byte(`{"uuid":"device"}`)}
}

func TestThreeReplicasCommitDedupConflictAndDelete(t *testing.T) {
	n := newNetwork(t)
	c := command("register-1", "device", 0)
	r := n.propose(1, c)
	if r.Code != "ok" || r.Version != 1 {
		t.Fatal(r)
	}
	for id, g := range n.nodes {
		got, err := g.LocalResource("fingerprint", "device")
		if err != nil || got.Version != 1 {
			t.Fatalf("node %d: %+v %v", id, got, err)
		}
	}
	duplicate := n.propose(1, c)
	if duplicate != r {
		t.Fatal("retry changed durable receipt")
	}
	conflict := n.propose(1, command("stale", "device", 0))
	if conflict.Code != "version_conflict" || conflict.Version != 1 {
		t.Fatal(conflict)
	}
	c.RequestID = "remove"
	c.ExpectedVersion = 1
	c.Value = nil
	c.Delete = true
	n.propose(1, c)
	res, err := n.nodes[2].LocalResource("fingerprint", "device")
	if err != nil || !res.Deleted || res.Version != 2 {
		t.Fatal(res, err)
	}
	if n.propose(1, command("stale-create", "device", 0)).Code != "version_conflict" {
		t.Fatal("stale resurrection")
	}
	reuse := command("register-1", "other", 0)
	if _, err := n.nodes[1].Propose(context.Background(), reuse); err == nil {
		t.Fatal("request ID reused")
	}
	if _, err := n.nodes[2].Propose(context.Background(), command("follower", "d", 0)); !errors.Is(err, ErrNotLeader) {
		t.Fatal(err)
	}
}

func TestPartitionMinorityCannotAcknowledgeMajorityElectsAndHeals(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("before", "before", 0))
	n.isolate(1, true)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, err := n.drive(func() (Result, error) { return n.nodes[1].Propose(ctx, command("minority", "orphan", 0)) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("minority acknowledged: %v", err)
	}
	if _, found, _ := n.nodes[1].Receipt("minority"); found {
		t.Fatal("uncommitted receipt published")
	}
	n.tick(40)
	leader := n.leader(1)
	if leader == 0 {
		t.Fatal("majority failed to elect")
	}
	n.propose(leader, command("majority", "accepted", 0))
	n.isolate(1, false)
	n.tick(20)
	for id, g := range n.nodes {
		r, err := g.LocalResource("fingerprint", "accepted")
		if err != nil || r.Version != 1 {
			t.Fatalf("node %d did not heal: %+v %v", id, r, err)
		}
		orphan, _ := g.LocalResource("fingerprint", "orphan")
		if orphan.Version != 0 {
			t.Fatal("minority uncommitted effect survived")
		}
	}
}

func TestConcurrentCASExactlyOneWinner(t *testing.T) {
	n := newNetwork(t)
	const writers = 32
	var wg sync.WaitGroup
	results := make(chan Result, writers)
	errs := make(chan error, writers)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, err := n.nodes[1].Propose(ctx, command(fmt.Sprintf("concurrent-%d", i), "same", 0))
			results <- r
			errs <- err
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
loop:
	for {
		n.pump()
		select {
		case <-done:
			break loop
		case <-ctx.Done():
			t.Fatal("concurrent proposals timed out")
		case <-time.After(time.Millisecond):
		}
	}
	winners := 0
	for i := 0; i < writers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		r := <-results
		if r.Code == "ok" {
			winners++
		} else if r.Code != "version_conflict" {
			t.Fatal(r)
		}
	}
	if winners != 1 {
		t.Fatalf("winners=%d", winners)
	}
	n.pump()
	for _, g := range n.nodes {
		r, _ := g.LocalResource("fingerprint", "same")
		if r.Version != 1 {
			t.Fatal(r)
		}
	}
}

func TestRestartAndLaggingFollowerSnapshot(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("initial", "initial", 0))
	n.mu.Lock()
	if err := n.nodes[3].Close(); err != nil {
		t.Fatal(err)
	}
	delete(n.nodes, 3)
	n.mu.Unlock()
	for i := 0; i < 25; i++ {
		n.propose(1, command(fmt.Sprintf("during-%d", i), fmt.Sprintf("device-%d", i), 0))
	}
	g, err := Open(n.configs[3])
	if err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.nodes[3] = g
	n.mu.Unlock()
	n.tick(20)
	if n.snapshots == 0 {
		t.Fatal("lagging follower never received a snapshot")
	}
	for i := 0; i < 25; i++ {
		r, err := g.LocalResource("fingerprint", fmt.Sprintf("device-%d", i))
		if err != nil || r.Version != 1 {
			t.Fatal(i, r, err)
		}
	}
	// Restart every replica from its own disk. Changed bootstrap peers must NOT
	// replace the already committed membership.
	n.mu.Lock()
	for id, old := range n.nodes {
		old.Close()
		cfg := n.configs[id]
		cfg.Peers = []uint64{id}
		fresh, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		n.nodes[id] = fresh
	}
	n.mu.Unlock()
	n.tick(40)
	leader := n.leader(0)
	if leader == 0 {
		t.Fatal("restart election failed")
	}
	r := n.propose(leader, command("initial", "initial", 0))
	if r.Version != 1 {
		t.Fatal("restart lost dedup receipt")
	}
	n.propose(leader, command("after-restart", "after", 0))
}

func TestConfChangeLearnerCatchupPromotionRemoval(t *testing.T) {
	n := newNetwork(t)
	cfg := Config{ID: 4, GroupID: "gateway", Path: filepath.Join(t.TempDir(), "4.db"), SnapshotEvery: 8}
	g, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.nodes[4] = g
	n.configs[4] = cfg
	if _, err := n.nodes[1].ChangeMember(context.Background(), "unsafe-add", pb.ConfChangeAddNode, 4); err == nil {
		t.Fatal("voter added without learner")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := n.drive(func() (Result, error) { return n.nodes[1].ChangeMember(ctx, "learner", pb.ConfChangeAddLearnerNode, 4) })
	if err != nil || r.Code != "ok" {
		t.Fatal(r, err)
	}
	n.tick(3)
	if _, err := n.drive(func() (Result, error) { return n.nodes[1].ChangeMember(ctx, "promote", pb.ConfChangeAddNode, 4) }); err != nil {
		t.Fatal(err)
	}
	n.propose(1, command("four", "device-four", 0))
	if r, _ := g.LocalResource("fingerprint", "device-four"); r.Version != 1 {
		t.Fatal("new voter not receiving state")
	}
	if _, err := n.drive(func() (Result, error) { return n.nodes[1].ChangeMember(ctx, "remove", pb.ConfChangeRemoveNode, 3) }); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	n.nodes[3].Close()
	delete(n.nodes, 3)
	n.mu.Unlock()
	n.propose(1, command("after-removal", "remaining", 0))
	// Membership state must survive restart and cannot be reverted by YAML.
	n.mu.Lock()
	n.nodes[1].Close()
	fresh, err := Open(n.configs[1])
	if err != nil {
		t.Fatal(err)
	}
	n.nodes[1] = fresh
	n.mu.Unlock()
	n.tick(40)
	leader := n.leader(0)
	if leader == 0 {
		t.Fatal("membership restart failed")
	}
	n.propose(leader, command("membership-restart", "state", 0))
}

func TestValidationIdentityAndStorageFailureStopReplica(t *testing.T) {
	path := filepath.Join(t.TempDir(), "single.db")
	cfg := Config{ID: 1, GroupID: "one", Path: path, Peers: []uint64{1}}
	g, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Campaign(); err != nil {
		t.Fatal(err)
	}
	c := command("valid", "d", 0)
	if _, err := g.Propose(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	g.Close()
	wrong := cfg
	wrong.ID = 2
	if bad, err := Open(wrong); err == nil {
		bad.Close()
		t.Fatal("identity mismatch allowed")
	}
	g, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.Campaign()
	c.RequestID = "unsupported"
	c.Resource = "ca_private_key"
	if _, err := g.Propose(context.Background(), c); err == nil {
		t.Fatal("unowned resource allowed")
	}
	// A forced disk error is a fail-stop test, not a simulated network error.
	g.disk.db.Close()
	if err := g.Tick(); err == nil { // a heartbeat can have no disk writes; proposal must fail
		_, err = g.Propose(context.Background(), command("disk-error", "x", 0))
		if err == nil {
			t.Fatal("storage failure ignored")
		}
	}
	if _, err := g.Status(); err == nil {
		t.Fatal("failed replica still reports healthy")
	}
}
