package grpc

import (
	"Threshold/pkg/proto/pb"
	"context"
	rp "go.etcd.io/raft/v3/raftpb"
)

type clusterControl struct {
	pb.UnimplementedClusterControlServer
	handler *Handler
}

func (s *clusterControl) GetStatus(ctx context.Context, r *pb.ClusterStatusRequest) (*pb.ClusterStatusResponse, error) {
	if s.handler.cluster == nil {
		return &pb.ClusterStatusResponse{}, nil
	}
	status, err := s.handler.cluster.Group.Status()
	if err != nil {
		return nil, err
	}
	return &pb.ClusterStatusResponse{Enabled: true, Id: status.ID, Leader: status.Lead, Term: status.Term, Commit: status.Commit, Applied: status.Applied}, nil
}
func (s *clusterControl) ChangeMember(ctx context.Context, r *pb.ClusterMemberRequest) (*pb.ClusterMemberResponse, error) {
	h := s.handler
	if err := h.validateAdminToken(r.Token); err != nil {
		return &pb.ClusterMemberResponse{Reason: err.Error()}, nil
	}
	if h.cluster == nil {
		return &pb.ClusterMemberResponse{Reason: "cluster disabled"}, nil
	}
	var kind rp.ConfChangeType
	switch r.Action {
	case "add-learner":
		kind = rp.ConfChangeAddLearnerNode
		if err := h.cluster.Host.ValidateEndpoint(r.Endpoint); err != nil {
			return &pb.ClusterMemberResponse{Reason: err.Error()}, nil
		}
	case "promote":
		kind = rp.ConfChangeAddNode
	case "remove":
		kind = rp.ConfChangeRemoveNode
	default:
		return &pb.ClusterMemberResponse{Reason: "unknown membership action"}, nil
	}
	result, err := h.controlNode.ChangeControlMember(ctx, r.RequestId, kind, r.MemberId, r.Endpoint)
	if err != nil {
		return &pb.ClusterMemberResponse{Reason: err.Error()}, nil
	}
	return &pb.ClusterMemberResponse{Success: true, Index: result.Index}, nil
}
