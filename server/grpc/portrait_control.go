package grpc

import (
	"context"

	pb "Threshold/pkg/proto/pb"
	"Threshold/server/decision"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type portraitControl struct {
	pb.UnimplementedPortraitControlServer
	handler *Handler
}

func (s *portraitControl) authorize(token string) error {
	if err := s.handler.validateAdminToken(token); err != nil {
		return status.Error(codes.Unauthenticated, err.Error())
	}
	if s.handler.analyzer == nil {
		return status.Error(codes.FailedPrecondition, "portrait analyzer disabled")
	}
	return nil
}

func (s *portraitControl) ListPostures(ctx context.Context, req *pb.PortraitListRequest) (*pb.PortraitListResponse, error) {
	if err := s.authorize(req.GetToken()); err != nil {
		return nil, err
	}
	stats := s.handler.analyzer.Stats()
	result := &pb.PortraitListResponse{Accepted: stats.Accepted, Processed: stats.Processed, Overflow: stats.Overflow, Failures: stats.Failures, QueueDepth: int32(stats.QueueDepth), MaxQueueLagMs: stats.MaxQueueLagMS}
	for _, p := range s.handler.analyzer.Postures() {
		result.Postures = append(result.Postures, postureProto(p))
	}
	return result, nil
}

func (s *portraitControl) ClearPosture(ctx context.Context, req *pb.PortraitClearRequest) (*pb.PortraitPosture, error) {
	if err := s.authorize(req.GetToken()); err != nil {
		return nil, err
	}
	if req.GetSubject() == "" || (req.GetScope() != "user" && req.GetScope() != "device") || req.GetExpectedGeneration() == 0 {
		return nil, status.Error(codes.InvalidArgument, "scope, subject and expected_generation are required")
	}
	p, err := s.handler.analyzer.Clear(req.GetScope(), req.GetSubject(), req.GetExpectedGeneration())
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return postureProto(p), nil
}

func postureProto(p decision.Posture) *pb.PortraitPosture {
	return &pb.PortraitPosture{Scope: p.Scope, Subject: p.Subject, Blocked: p.Blocked, RuleId: p.RuleID, Reason: p.Reason, Action: p.Action.String(), Generation: p.Generation, UpdatedAtMs: p.UpdatedAt.UnixMilli(), ExpiresAtMs: p.ExpiresAt.UnixMilli(), ConnectionId: p.ConnectionID}
}
