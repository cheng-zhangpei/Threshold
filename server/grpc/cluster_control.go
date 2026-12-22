package grpc

import (
	"Threshold/pkg/proto/pb"
	"Threshold/server/consensus"
	"context"
	"errors"
	"fmt"
	rp "go.etcd.io/raft/v3/raftpb"
)

type clusterControl struct {
	pb.UnimplementedClusterControlServer
	handler *Handler
}

func (s *clusterControl) TransferLeader(ctx context.Context, r *pb.ClusterTransferRequest) (*pb.ClusterTransferResponse, error) {
	h := s.handler
	if err := h.validateAdminToken(r.Token); err != nil {
		return &pb.ClusterTransferResponse{Reason: err.Error()}, nil
	}
	if h.cluster == nil || r.ExpectedConfVersion == nil {
		return &pb.ClusterTransferResponse{Reason: "cluster and expected_conf_version required"}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := h.controlNode.TransferControlLeader(r.ExpectedLeader, r.TargetId, *r.ExpectedConfVersion); err != nil {
		return &pb.ClusterTransferResponse{Reason: err.Error()}, nil
	}
	return &pb.ClusterTransferResponse{Accepted: true}, nil
}

// gRPC 先于 TCP Listener 启动，未就绪时不提供负载样本。
func (s *Server) SetListenerLoad(read func() *pb.ListenerLoad) {
	s.handler.listenerLoad.Store(&read)
}

func (s *clusterControl) GetStatus(ctx context.Context, r *pb.ClusterStatusRequest) (*pb.ClusterStatusResponse, error) {
	if s.handler.cluster == nil {
		return &pb.ClusterStatusResponse{}, nil
	}
	status, err := s.handler.cluster.Group.Status()
	if err != nil {
		return nil, err
	}
	resp := &pb.ClusterStatusResponse{Enabled: true, Id: status.ID, Leader: status.Lead, Term: status.Term, Commit: status.Commit, Applied: status.Applied}
	if read := s.handler.listenerLoad.Load(); r.GetIncludeLoad() && read != nil && *read != nil {
		resp.Load = (*read)()
	}
	return resp, nil
}
func (s *clusterControl) ChangeMember(ctx context.Context, r *pb.ClusterMemberRequest) (*pb.ClusterMemberResponse, error) {
	h := s.handler
	if err := h.validateAdminToken(r.Token); err != nil {
		return &pb.ClusterMemberResponse{Reason: err.Error()}, nil
	}
	if h.cluster == nil {
		return &pb.ClusterMemberResponse{Reason: "cluster disabled"}, nil
	}
	if r.ExpectedConfVersion == nil {
		return &pb.ClusterMemberResponse{Reason: "expected_conf_version required; read GetMembership first", Code: "expected_conf_version_required"}, nil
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
	result, err := h.controlNode.ChangeControlMemberAt(ctx, r.RequestId, kind, r.MemberId, r.GetExpectedConfVersion(), r.Endpoint)
	if err != nil {
		if errors.Is(err, consensus.ErrConfVersionConflict) {
			return &pb.ClusterMemberResponse{Reason: err.Error(), Code: "conf_version_conflict"}, nil
		}
		return &pb.ClusterMemberResponse{Reason: err.Error()}, nil
	}
	return &pb.ClusterMemberResponse{Success: true, Index: result.Index, ConfVersion: result.Index}, nil
}

// GetMembership 不公开拓扑或进度给匿名客户端；barrier 后读 Leader 视图。
// 此视图用来做下一步计划，最终 ConfChange 仍重新验证角色、成员及追平条件。
func (s *clusterControl) GetMembership(ctx context.Context, r *pb.ClusterMembershipRequest) (*pb.ClusterMembershipResponse, error) {
	h := s.handler
	if h.cluster == nil {
		return nil, fmt.Errorf("cluster disabled")
	}
	if err := h.cluster.Sync(ctx); err != nil {
		return nil, err
	}
	if err := h.validateAdminToken(r.Token); err != nil {
		return nil, err
	}
	view, err := h.cluster.Group.MembershipView()
	if err != nil {
		return nil, err
	}
	out := &pb.ClusterMembershipResponse{Leader: view.Leader, Commit: view.Commit, Applied: view.Applied, RetiredIds: view.Retired, ConfVersion: &view.ConfVersion}
	for _, m := range view.Members {
		out.Members = append(out.Members, &pb.ClusterMemberInfo{Id: m.ID, Learner: m.Learner, MatchIndex: m.Match, Endpoint: m.Endpoint})
	}
	return out, nil
}
