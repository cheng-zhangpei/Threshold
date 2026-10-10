package consensus

import (
	"context"
	"errors"
	pb "go.etcd.io/raft/v3/raftpb"
	"testing"
)

func TestMembershipViewLeaderProgressAndRetiredIDs(t *testing.T) {
	n := newNetwork(t)
	v, e := n.nodes[1].MembershipView()
	if e != nil || len(v.Members) != 3 || v.Leader != 1 {
		t.Fatal(v, e)
	}
	if _, e = n.nodes[2].MembershipView(); !errors.Is(e, ErrNotLeader) {
		t.Fatal("follower returned authoritative topology", e)
	}
	if _, e = n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(context.Background(), "view-add", pb.ConfChangeAddLearnerNode, 4, "threshold-3.threshold-peer:7001")
	}); e != nil {
		t.Fatal(e)
	}
	v, e = n.nodes[1].MembershipView()
	if e != nil || len(v.Members) != 4 || !v.Members[3].Learner || v.Members[3].Endpoint != "threshold-3.threshold-peer:7001" {
		t.Fatal(v, e)
	}
	if _, e = n.drive(func() (Result, error) {
		return n.nodes[1].ChangeMember(context.Background(), "view-remove", pb.ConfChangeRemoveNode, 4)
	}); e != nil {
		t.Fatal(e)
	}
	v, e = n.nodes[1].MembershipView()
	if e != nil || len(v.Members) != 3 || len(v.Retired) != 1 || v.Retired[0] != 4 {
		t.Fatal(v, e)
	}
}
