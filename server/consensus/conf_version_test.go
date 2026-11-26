package consensus

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	bolt "go.etcd.io/bbolt"
	pb "go.etcd.io/raft/v3/raftpb"
)

func TestConfVersionConcurrentDecisions(t *testing.T) {
	n := newNetwork(t)
	v, _ := n.nodes[1].MembershipView()
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, id := range []uint64{4, 5} {
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			_, err := n.nodes[1].ChangeMemberAt(context.Background(), fmt.Sprintf("concurrent-%d", id), pb.ConfChangeAddLearnerNode, id, v.ConfVersion)
			results <- err
		}(id)
	}
	_, err := n.drive(func() (Result, error) { wg.Wait(); return Result{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	success := 0
	for range 2 {
		err := <-results
		if err == nil {
			success++
		} else if !errors.Is(err, ErrPendingChange) && !errors.Is(err, ErrConfVersionConflict) {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("same version accepted %d concurrent decisions", success)
	}
}

func TestConfVersionCASDedupRestartAndSnapshot(t *testing.T) {
	n := newNetwork(t)
	ctx := context.Background()
	before, err := n.nodes[1].MembershipView()
	if err != nil {
		t.Fatal(err)
	}
	add, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMemberAt(ctx, "version-add", pb.ConfChangeAddLearnerNode, 4, before.ConfVersion, "127.0.0.1:9004")
	})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := n.nodes[1].MembershipView()
	if v.ConfVersion != add.Index || v.ConfVersion <= before.ConfVersion {
		t.Fatalf("version not advanced at apply: %+v %+v", v, add)
	}
	for _, expected := range []uint64{before.ConfVersion, v.ConfVersion} {
		retry, err := n.nodes[1].ChangeMemberAt(ctx, "version-add", pb.ConfChangeAddLearnerNode, 4, expected, "127.0.0.1:9004")
		if err != nil || retry != add {
			t.Fatalf("receipt must win over CAS: %+v %v", retry, err)
		}
	}
	if _, err := n.nodes[1].ChangeMemberAt(ctx, "version-add", pb.ConfChangeRemoveNode, 4, v.ConfVersion); err == nil {
		t.Fatal("request ID accepted a different action")
	}
	if _, err := n.nodes[1].ChangeMemberAt(ctx, "stale-remove", pb.ConfChangeRemoveNode, 4, before.ConfVersion); !errors.Is(err, ErrConfVersionConflict) {
		t.Fatalf("stale decision accepted: %v", err)
	}
	n.propose(1, command("ordinary-write", "device", 0))
	afterWrite, _ := n.nodes[1].MembershipView()
	if afterWrite.ConfVersion != v.ConfVersion {
		t.Fatal("ordinary command changed membership version")
	}
	// 新 learner 实际通过快照接收成员状态和版本，不只测试本地 JSON 编解码。
	cfg := Config{ID: 4, GroupID: "gateway", Path: filepath.Join(t.TempDir(), "4.db")}
	g, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.nodes[4], n.configs[4] = g, cfg
	n.tick(10)
	for id, node := range n.nodes {
		if err := node.disk.db.View(func(tx *bolt.Tx) error {
			version, err := readConfVersion(tx)
			if err != nil || version != v.ConfVersion {
				t.Fatalf("node %d version=%d want=%d err=%v", id, version, v.ConfVersion, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	remove, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMemberAt(ctx, "version-remove", pb.ConfChangeRemoveNode, 4, v.ConfVersion)
	})
	if err != nil {
		t.Fatal(err)
	}
	// 数量回到 3，但旧版本不能再次用于新的动作。
	if _, err := n.nodes[1].ChangeMemberAt(ctx, "stale-add-five", pb.ConfChangeAddLearnerNode, 5, before.ConfVersion); !errors.Is(err, ErrConfVersionConflict) {
		t.Fatal("same count hid membership history", err)
	}
	for id, node := range n.nodes {
		node.Close()
		n.nodes[id], err = Open(n.configs[id])
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := n.nodes[2].Campaign(); err != nil {
		t.Fatal(err)
	}
	n.pump()
	v, err = n.nodes[2].MembershipView()
	if err != nil || v.ConfVersion != remove.Index {
		t.Fatalf("restart/leader change lost version: %+v %v", v, err)
	}
}

func TestLegacyConfVersionRecoveredFromReceipts(t *testing.T) {
	n := newNetwork(t)
	r, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(context.Background(), "legacy", pb.ConfChangeAddLearnerNode, 4)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.nodes[1].disk.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Delete([]byte("conf_version"))
	}); err != nil {
		t.Fatal(err)
	}
	v, err := n.nodes[1].MembershipView()
	if err != nil || v.ConfVersion != r.Index {
		t.Fatalf("legacy recovery: %+v %v", v, err)
	}
}
