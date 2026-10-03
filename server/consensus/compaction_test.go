package consensus

import (
	"context"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	pb "go.etcd.io/raft/v3/raftpb"
)

func TestDiskCompactionRetainsStateReceiptsAndRestart(t *testing.T) {
	cfg := Config{ID: 1, GroupID: "compact", Path: filepath.Join(t.TempDir(), "raft.db"), Peers: []uint64{1}, SnapshotEvery: 4}
	g, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Campaign(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if _, err := g.Propose(context.Background(), command(fmt.Sprint(i), "device", uint64(i))); err != nil {
			t.Fatal(err)
		}
	}
	snap, _ := g.memory.Snapshot()
	if err := g.disk.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(logBucket).Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			if binary.BigEndian.Uint64(k) <= snap.Metadata.Index {
				return fmt.Errorf("compacted prefix still retained")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := g.disk.compact(g.applied + 1); err == nil {
		t.Fatal("removed unapplied log")
	}
	g.Close()
	g, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	value, err := g.LocalResource("fingerprint", "device")
	if err != nil || value.Version != 40 {
		t.Fatal(value, err)
	}
	if receipt, found, err := g.Receipt("0"); err != nil || !found || receipt.Version != 1 {
		t.Fatal(receipt, found, err)
	}
}

func TestMembershipEndpointSnapshotAndRetiredID(t *testing.T) {
	n := newNetwork(t)
	ctx := context.Background()
	if _, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(ctx, "{json-looking-id}", pb.ConfChangeAddLearnerNode, 4, "127.0.0.1:9004")
	}); err != nil {
		t.Fatal(err)
	}
	for _, g := range n.nodes {
		r, err := g.MemberEndpoint(4)
		if err != nil || string(r.Value) != "127.0.0.1:9004" {
			t.Fatal(r, err)
		}
	}
	if _, err := n.drive(func() (Result, error) { return n.nodes[1].ChangeMember(ctx, "retire-four", pb.ConfChangeRemoveNode, 4) }); err != nil {
		t.Fatal(err)
	}
	if _, err := n.nodes[1].ChangeMember(ctx, "reuse-four", pb.ConfChangeAddLearnerNode, 4, "127.0.0.1:9005"); err == nil {
		t.Fatal("reused retired identity")
	}
	for id, g := range n.nodes {
		g.Close()
		replacement, err := Open(n.configs[id])
		if err != nil {
			t.Fatal(err)
		}
		n.nodes[id] = replacement
		r, err := replacement.MemberEndpoint(4)
		if err != nil || !r.Deleted {
			t.Fatal(r, err)
		}
	}
}

// A compacted/restarted leader cannot bootstrap a new learner using a snapshot
// taken before that learner existed. Check both ConfState and actual catch-up.
func TestNewLearnerAfterCheckpointGetsCurrentMembershipSnapshot(t *testing.T) {
	n := newNetwork(t)
	for i := 0; i < 12; i++ {
		n.propose(1, command(fmt.Sprintf("snapshot-seed-%d", i), "seed", uint64(i)))
	}
	for _, g := range n.nodes {
		g.cfg.SnapshotEvery = 1024 // Membership must refresh below the cadence.
	}
	if _, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(context.Background(), "learner-after-checkpoint", pb.ConfChangeAddLearnerNode, 4, "127.0.0.1:9004")
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := n.nodes[1].memory.Snapshot()
	if err != nil || len(snap.Metadata.ConfState.Learners) != 1 || snap.Metadata.ConfState.Learners[0] != 4 {
		t.Fatalf("transport snapshot excludes new learner: %+v %v", snap.Metadata, err)
	}
	cfg := Config{ID: 4, GroupID: "gateway", Path: filepath.Join(t.TempDir(), "4.db"), SnapshotEvery: 1024}
	g, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.nodes[4], n.configs[4] = g, cfg
	before := n.snapshots
	n.tick(10)
	if r, err := g.LocalResource("fingerprint", "seed"); err != nil || r.Version != 12 || n.snapshots <= before {
		t.Fatalf("new learner failed snapshot catch-up: %+v %v snapshots=%d", r, err, n.snapshots-before)
	}
}

func TestRemovingLeaderElectsRemainingVotersAndPersistsExclusion(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("before-leader-removal", "existing", 0))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(ctx, "remove-leader", pb.ConfChangeRemoveNode, 1)
	}); err != nil {
		t.Fatal(err)
	}
	if n.nodes[1].IsMember() {
		t.Fatal("removed leader retained membership")
	}
	n.tick(50)
	leader := n.leader(1)
	if leader == 0 {
		t.Fatal("remaining voters failed to elect")
	}
	n.propose(leader, command("after-leader-removal", "new", 0))
	for _, id := range []uint64{2, 3} {
		r, err := n.nodes[id].LocalResource("fingerprint", "new")
		if err != nil || r.Version != 1 {
			t.Fatal(id, r, err)
		}
	}
	n.nodes[1].Close()
	fresh, err := Open(n.configs[1])
	if err != nil {
		t.Fatal(err)
	}
	n.nodes[1] = fresh
	if fresh.IsMember() {
		t.Fatal("stale bootstrap YAML resurrected removed leader")
	}
}
