package node

import (
	"context"
	"errors"

	"Threshold/server/consensus"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

var ErrConsensusDisabled = errors.New("node: consensus control plane is not attached")

// MutateControl is the Node-owned commit boundary for a prepared control-plane
// fact. Authentication and business validation belong to the RPC/resource
// layer; followers must not re-run password hashing or external plugin calls.
// The controlplane Cluster materializes committed resources before admitting
// new work; this method itself never updates a live cache before commitment.
func (n *Node) MutateControl(ctx context.Context, command consensus.Command) (consensus.Result, error) {
	if n.controlPlane == nil {
		return consensus.Result{}, ErrConsensusDisabled
	}
	// 本质上我要改变控制面板的状态，这里我们就要调用Propose将msg往raft状态机送。
	// 这一步是同步的，也就是控制面板会停在这里知道Propose返回。
	return n.controlPlane.Propose(ctx, command)
}

// ReadControl never substitutes a local stale read for a quorum read. Callers
// should surface not-leader/timeout rather than silently using cached policy.
func (n *Node) ReadControl(ctx context.Context, resource, key string) (consensus.Resource, error) {
	if n.controlPlane == nil {
		return consensus.Resource{}, ErrConsensusDisabled
	}
	return n.controlPlane.ReadResource(ctx, resource, key)
}

// ChangeControlMember is the same Node entry point for administrative
// ConfChangeV2. Bootstrap YAML cannot undo committed membership changes.
func (n *Node) ChangeControlMember(ctx context.Context, requestID string, kind pb.ConfChangeType, memberID uint64, endpoint ...string) (consensus.Result, error) {
	if n.controlPlane == nil {
		return consensus.Result{}, ErrConsensusDisabled
	}
	return n.controlPlane.ChangeMember(ctx, requestID, kind, memberID, endpoint...)
}

func (n *Node) ControlStatus() (raft.BasicStatus, error) {
	if n.controlPlane == nil {
		return raft.BasicStatus{}, ErrConsensusDisabled
	}
	return n.controlPlane.Status()
}

// ChangeControlMemberAt 为外部成员管理提供版本前置条件；不在 Node 层先读后写。
func (n *Node) ChangeControlMemberAt(ctx context.Context, requestID string, kind pb.ConfChangeType, memberID, expected uint64, endpoint string) (consensus.Result, error) {
	if n.controlPlane == nil {
		return consensus.Result{}, ErrConsensusDisabled
	}
	return n.controlPlane.ChangeMemberAt(ctx, requestID, kind, memberID, expected, endpoint)
}

func (n *Node) TransferControlLeader(expectedLeader, target, expectedVersion uint64) error {
	if n.controlPlane == nil {
		return ErrConsensusDisabled
	}
	return n.controlPlane.TransferLeadership(expectedLeader, target, expectedVersion)
}
