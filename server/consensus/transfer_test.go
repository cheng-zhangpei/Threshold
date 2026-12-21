package consensus

import (
	"context"
	"errors"
	pb "go.etcd.io/raft/v3/raftpb"
	"testing"
	"time"
)

func TestLeaderTransferUsesRealRaftWithoutMembershipChange(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("before-transfer", "device", 0))
	view, err := n.nodes[1].MembershipView()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.nodes[1].TransferLeadership(1, 2, view.ConfVersion); err != nil {
		t.Fatal(err)
	}
	// 调用只把消息排入传输；尚未投递，Leader 必须仍然是 1。
	if n.leader(0) != 1 {
		t.Fatal("transfer unexpectedly synchronous")
	}
	n.pump()
	if n.leader(0) != 2 {
		t.Fatal("transfer failed")
	}
	n.propose(2, command("after-transfer", "other", 0))
	after, err := n.nodes[2].MembershipView()
	if err != nil || after.ConfVersion != view.ConfVersion || len(after.Members) != 3 {
		t.Fatal("transfer changed membership", after, err)
	}
}

func TestLeaderTransferRejectsStaleAndInvalidTargets(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("warmup", "device", 0))
	v, _ := n.nodes[1].MembershipView()
	if err := n.nodes[1].TransferLeadership(1, 2, v.ConfVersion+1); !errors.Is(err, ErrConfVersionConflict) {
		t.Fatal(err)
	}
	for _, target := range []uint64{0, 1, 99} {
		if err := n.nodes[1].TransferLeadership(1, target, v.ConfVersion); err == nil {
			t.Fatal("invalid target accepted", target)
		}
	}
	if err := n.nodes[2].TransferLeadership(1, 3, v.ConfVersion); !errors.Is(err, ErrNotLeader) {
		t.Fatal(err)
	}
}

func TestPartitionedTransferDoesNotImplyCompletion(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("warmup", "device", 0))
	v, _ := n.nodes[1].MembershipView()
	n.isolate(2, true)
	if err := n.nodes[1].TransferLeadership(1, 2, v.ConfVersion); err != nil {
		t.Fatal(err)
	}
	n.pump()
	if n.leader(0) != 1 {
		t.Fatal("isolated target became leader")
	}
	n.tick(20)
	if n.leader(2) == 0 {
		t.Fatal("healthy quorum unavailable after transfer timeout")
	}
}

func TestLeaderTransferRejectsLearner(t *testing.T) {
	n := newNetwork(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(ctx, "new-learner", pb.ConfChangeAddLearnerNode, 4)
	}); err != nil {
		t.Fatal(err)
	}
	v, err := n.nodes[1].MembershipView()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.nodes[1].TransferLeadership(1, 4, v.ConfVersion); err == nil {
		t.Fatal("learner accepted as transfer target")
	}
}
