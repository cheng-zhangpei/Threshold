// Package sageadapter adapts the existing SAGE Runtime v1 service to the
// generic Threshold RuntimePlugin v1 contract. It runs in a separate process;
// Threshold's main server depends only on RuntimePlugin.
package sageadapter

import (
	"context"
	"fmt"
	"sync"

	pb "Threshold/pkg/proto/pb"
	"Threshold/server/security/runtimeplugin"
	"gopkg.in/yaml.v3"
)

type instance struct {
	domainID   string
	generation string
}

type Server struct {
	pb.UnimplementedRuntimePluginServer
	mu        sync.RWMutex
	sage      pb.SageRuntimeClient
	instances map[string]instance
}

func New(sage pb.SageRuntimeClient) (*Server, error) {
	if sage == nil {
		return nil, fmt.Errorf("SAGE Runtime client is required")
	}
	return &Server{sage: sage, instances: map[string]instance{}}, nil
}

func (s *Server) GetInfo(context.Context, *pb.PluginInfoRequest) (*pb.PluginInfoReply, error) {
	return &pb.PluginInfoReply{Name: "sage", Version: "sage-runtime-v1-adapter", ApiVersion: runtimeplugin.APIVersion,
		Capabilities: []string{runtimeplugin.TransactionalCapability}}, nil
}

func (s *Server) Configure(ctx context.Context, req *pb.PluginConfigureRequest) (*pb.PluginConfigureReply, error) {
	if req.GetInstanceId() == "" || req.GetGeneration() == "" {
		return nil, fmt.Errorf("instance_id and generation are required")
	}
	if len(req.GetConfiguration()) == 0 {
		return nil, fmt.Errorf("SAGE manifest configuration is empty")
	}
	var manifest struct {
		DomainID      string `yaml:"domain_id"`
		DomainVersion string `yaml:"domain_version"`
	}
	if err := yaml.Unmarshal(req.GetConfiguration(), &manifest); err != nil {
		return nil, fmt.Errorf("parse SAGE manifest header: %w", err)
	}
	if manifest.DomainID == "" || manifest.DomainVersion == "" {
		return nil, fmt.Errorf("SAGE manifest domain_id and domain_version are required")
	}
	if manifest.DomainVersion != req.GetGeneration() {
		return &pb.PluginConfigureReply{Ready: false, Reason: fmt.Sprintf("manifest generation %q does not match requested %q", manifest.DomainVersion, req.GetGeneration()),
			ActiveGeneration: manifest.DomainVersion}, nil
	}
	// The current SAGE Runtime keys state by domain_id. Do not overwrite an
	// active generation during Threshold's atomic reload; a new generation must
	// use a new domain_id or a separately rolled adapter/runtime instance.
	s.mu.RLock()
	for _, active := range s.instances {
		if active.domainID == manifest.DomainID && active.generation != manifest.DomainVersion {
			s.mu.RUnlock()
			return &pb.PluginConfigureReply{Ready: false,
				Reason:           fmt.Sprintf("SAGE domain %q already serves generation %q", active.domainID, active.generation),
				ActiveGeneration: active.generation}, nil
		}
	}
	s.mu.RUnlock()
	status, err := s.sage.LoadDomain(ctx, &pb.LoadDomainRequest{ManifestYaml: string(req.GetConfiguration()), VerifyMaxStates: 100000})
	if err != nil {
		return nil, fmt.Errorf("load SAGE domain: %w", err)
	}
	if status.GetVerificationStatus() != "VERIFIED" {
		return &pb.PluginConfigureReply{Ready: false, Reason: status.GetVerificationDetail(), ActiveGeneration: status.GetDomainVersion()}, nil
	}
	if status.GetDomainId() == "" || status.GetDomainVersion() != req.GetGeneration() {
		return &pb.PluginConfigureReply{Ready: false,
			Reason:           fmt.Sprintf("SAGE returned domain=%q generation=%q", status.GetDomainId(), status.GetDomainVersion()),
			ActiveGeneration: status.GetDomainVersion()}, nil
	}
	s.mu.Lock()
	s.instances[req.GetInstanceId()] = instance{domainID: status.GetDomainId(), generation: status.GetDomainVersion()}
	s.mu.Unlock()
	return &pb.PluginConfigureReply{Ready: true, ActiveGeneration: status.GetDomainVersion()}, nil
}

func (s *Server) GetStatus(ctx context.Context, req *pb.PluginStatusRequest) (*pb.PluginStatusReply, error) {
	configured, ok := s.lookup(req.GetInstanceId())
	if !ok {
		return &pb.PluginStatusReply{InstanceId: req.GetInstanceId(), Ready: false, Reason: "instance is not configured"}, nil
	}
	status, err := s.sage.GetDomainStatus(ctx, &pb.GetDomainStatusRequest{DomainId: configured.domainID})
	if err != nil {
		return nil, fmt.Errorf("get SAGE domain status: %w", err)
	}
	ready := status.GetVerificationStatus() == "VERIFIED" && status.GetDomainVersion() == configured.generation
	return &pb.PluginStatusReply{InstanceId: req.GetInstanceId(), ActiveGeneration: status.GetDomainVersion(), Ready: ready,
		Reason: status.GetVerificationDetail()}, nil
}

func (s *Server) Decide(ctx context.Context, req *pb.PluginDecisionRequest) (*pb.PluginDecisionReply, error) {
	configured, err := s.validInstance(req.GetInstanceId(), req.GetExpectedGeneration())
	if err != nil {
		return nil, err
	}
	if req.GetOperation() == nil || req.GetOperation().GetNamespace() == "" || req.GetOperation().GetName() == "" {
		return nil, fmt.Errorf("operation namespace and name are required")
	}
	origin := &pb.InvocationOrigin{}
	if req.GetContext() != nil {
		origin.AppId = req.GetContext().GetAppId()
	}
	origin.Method = req.GetOperation().GetMethod()
	origin.Path = req.GetOperation().GetPath()
	origin.BodyJson = req.GetOperation().GetBodyJson()
	decision, err := s.sage.Decide(ctx, &pb.DecideRequest{DomainId: configured.domainID,
		ExpectedDomainVersion: configured.generation, Agent: req.GetOperation().GetNamespace(), Tool: req.GetOperation().GetName(),
		ParamsJson: req.GetOperation().GetParametersJson(), Origin: origin})
	if err != nil {
		return nil, fmt.Errorf("SAGE Decide: %w", err)
	}
	if decision.GetDomainId() != configured.domainID || decision.GetDomainVersion() != configured.generation {
		return nil, fmt.Errorf("SAGE decision generation mismatch")
	}
	result := pb.PluginDecision_PLUGIN_DECISION_DENY
	transactionID := ""
	if decision.GetAllowed() {
		if decision.GetDecisionId() == "" {
			return nil, fmt.Errorf("SAGE allowed without decision_id")
		}
		result = pb.PluginDecision_PLUGIN_DECISION_ALLOW
		transactionID = decision.GetDecisionId()
	}
	return &pb.PluginDecisionReply{Decision: result, Reason: decision.GetReason(), TransactionId: transactionID,
		ActiveGeneration: configured.generation, Metadata: map[string]string{"matched_action": decision.GetMatchedAction()}}, nil
}

func (s *Server) Commit(ctx context.Context, req *pb.PluginFinalizeRequest) (*pb.PluginFinalizeReply, error) {
	configured, err := s.validInstance(req.GetInstanceId(), req.GetExpectedGeneration())
	if err != nil {
		return nil, err
	}
	if req.GetTransactionId() == "" {
		return nil, fmt.Errorf("transaction_id is required")
	}
	if _, err := s.sage.Commit(ctx, &pb.CommitRequest{DomainId: configured.domainID, DecisionId: req.GetTransactionId()}); err != nil {
		return nil, fmt.Errorf("SAGE Commit: %w", err)
	}
	return &pb.PluginFinalizeReply{Success: true, ActiveGeneration: configured.generation}, nil
}

func (s *Server) Abort(ctx context.Context, req *pb.PluginFinalizeRequest) (*pb.PluginFinalizeReply, error) {
	configured, err := s.validInstance(req.GetInstanceId(), req.GetExpectedGeneration())
	if err != nil {
		return nil, err
	}
	if req.GetTransactionId() == "" {
		return nil, fmt.Errorf("transaction_id is required")
	}
	if _, err := s.sage.Abort(ctx, &pb.AbortRequest{DomainId: configured.domainID, DecisionId: req.GetTransactionId()}); err != nil {
		return nil, fmt.Errorf("SAGE Abort: %w", err)
	}
	return &pb.PluginFinalizeReply{Success: true, ActiveGeneration: configured.generation}, nil
}

func (s *Server) lookup(instanceID string) (instance, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	configured, ok := s.instances[instanceID]
	return configured, ok
}

func (s *Server) validInstance(instanceID, generation string) (instance, error) {
	configured, ok := s.lookup(instanceID)
	if !ok {
		return instance{}, fmt.Errorf("runtime plugin instance %q is not configured", instanceID)
	}
	if generation == "" || configured.generation != generation {
		return instance{}, fmt.Errorf("runtime plugin instance %q generation mismatch: active=%q requested=%q", instanceID, configured.generation, generation)
	}
	return configured, nil
}
