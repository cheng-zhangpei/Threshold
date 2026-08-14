package sagedomain

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	pb "Threshold/pkg/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// DecisionToken represents an allowed SAGE transition that must be committed
// or aborted after the protected backend operation finishes.
type DecisionToken struct {
	DomainID   string
	DecisionID string
}

type DecisionResult struct {
	Allowed    bool
	Reason     string
	EventTaint []string
	Token      *DecisionToken
}

// Enforcer is the data-path boundary used by the HTTP adapter. Tests can use a
// deterministic fake; production uses GRPCEnforcer.
type Enforcer interface {
	Decide(ctx context.Context, match Match) (DecisionResult, error)
	Commit(ctx context.Context, token DecisionToken) error
	Abort(ctx context.Context, token DecisionToken) error
	Close() error
}

type ClientFactory func(endpoint string) (pb.SageRuntimeClient, func() error, error)

func DefaultClientFactory(endpoint string) (pb.SageRuntimeClient, func() error, error) {
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, nil, err
	}
	return pb.NewSageRuntimeClient(conn), conn.Close, nil
}

type grpcSession struct {
	client  pb.SageRuntimeClient
	close   func() error
	timeout time.Duration
}

type GRPCEnforcer struct {
	domains  map[string]*grpcSession
	sessions []*grpcSession
}

// NewGRPCEnforcer connects to each referenced sidecar and activates every
// enabled domain from its confirmed manifest. Startup fails closed if the
// runtime does not report the exact configured domain generation as VERIFIED.
func NewGRPCEnforcer(cfg *Config, endpoints map[string]string, timeouts map[string]time.Duration, factory ClientFactory) (*GRPCEnforcer, error) {
	result := &GRPCEnforcer{domains: map[string]*grpcSession{}}
	if cfg == nil || !cfg.Enabled {
		return result, nil
	}
	if factory == nil {
		factory = DefaultClientFactory
	}
	byEndpoint := map[string]*grpcSession{}
	logicalDomains := map[string]string{}
	for _, domain := range cfg.Domains {
		if !domain.Enabled {
			continue
		}
		signature := domain.Sidecar + "\x00" + domain.Manifest + "\x00" + domain.DomainVersion + "\x00" + string(domain.CommitMode)
		if existing, exists := logicalDomains[domain.ID]; exists {
			if existing != signature {
				result.Close()
				return nil, fmt.Errorf("SAGE logical domain %q has inconsistent sidecar, manifest, generation, or commit mode across bindings", domain.ID)
			}
			// Another local binding already loaded this logical domain. Reusing
			// the session preserves one runtime state instead of creating replicas.
			continue
		}
		logicalDomains[domain.ID] = signature
		endpoint := endpoints[domain.Sidecar]
		if endpoint == "" {
			result.Close()
			return nil, fmt.Errorf("SAGE domain %q: sidecar endpoint is empty", domain.ID)
		}
		session := byEndpoint[endpoint]
		if session == nil {
			client, closeFn, err := factory(endpoint)
			if err != nil {
				result.Close()
				return nil, fmt.Errorf("SAGE sidecar %q: %w", domain.Sidecar, err)
			}
			timeout := timeouts[domain.Sidecar]
			if timeout <= 0 {
				timeout = 100 * time.Millisecond
			}
			session = &grpcSession{client: client, close: closeFn, timeout: timeout}
			byEndpoint[endpoint] = session
			result.sessions = append(result.sessions, session)
		}
		ctx, cancel := context.WithTimeout(context.Background(), session.timeout)
		activeStatus, statusErr := session.client.GetDomainStatus(ctx, &pb.GetDomainStatusRequest{DomainId: domain.ID})
		cancel()
		var domainStatus *pb.DomainStatus
		if statusErr == nil && activeStatus.GetDomainVersion() == domain.DomainVersion && activeStatus.GetVerificationStatus() == "VERIFIED" {
			domainStatus = activeStatus
		} else {
			if statusErr != nil && status.Code(statusErr) != codes.NotFound {
				result.Close()
				return nil, fmt.Errorf("SAGE domain %q status: %w", domain.ID, statusErr)
			}
			manifest, err := os.ReadFile(domain.Manifest)
			if err != nil {
				result.Close()
				return nil, fmt.Errorf("SAGE domain %q manifest: %w", domain.ID, err)
			}
			ctx, cancel = context.WithTimeout(context.Background(), session.timeout)
			domainStatus, err = session.client.LoadDomain(ctx, &pb.LoadDomainRequest{ManifestYaml: string(manifest), VerifyMaxStates: 100000})
			cancel()
			if err != nil {
				result.Close()
				return nil, fmt.Errorf("SAGE domain %q activation: %w", domain.ID, err)
			}
		}
		if domainStatus.GetDomainId() != domain.ID || domainStatus.GetDomainVersion() != domain.DomainVersion {
			result.Close()
			return nil, fmt.Errorf("SAGE domain %q activation returned id=%q version=%q", domain.ID, domainStatus.GetDomainId(), domainStatus.GetDomainVersion())
		}
		if domainStatus.GetVerificationStatus() != "VERIFIED" {
			result.Close()
			return nil, fmt.Errorf("SAGE domain %q is not VERIFIED: %s (%s)", domain.ID, domainStatus.GetVerificationStatus(), domainStatus.GetVerificationDetail())
		}
		result.domains[domain.ID] = session
	}
	return result, nil
}

func (e *GRPCEnforcer) Decide(ctx context.Context, match Match) (DecisionResult, error) {
	session := e.domains[match.DomainID]
	if session == nil {
		return DecisionResult{}, fmt.Errorf("SAGE domain %q has no active runtime session", match.DomainID)
	}
	params, err := json.Marshal(match.Params)
	if err != nil {
		return DecisionResult{}, fmt.Errorf("encode SAGE action params: %w", err)
	}
	callCtx, cancel := context.WithTimeout(ctx, session.timeout)
	defer cancel()
	reply, err := session.client.Decide(callCtx, &pb.DecideRequest{DomainId: match.DomainID,
		ExpectedDomainVersion: match.DomainVersion, Agent: match.Agent, Tool: match.Tool, ParamsJson: string(params)})
	if err != nil {
		return DecisionResult{}, err
	}
	result := DecisionResult{Allowed: reply.GetAllowed(), Reason: reply.GetReason(), EventTaint: append([]string(nil), reply.GetEventTaint()...)}
	if result.Allowed {
		if reply.GetDecisionId() == "" {
			return DecisionResult{}, fmt.Errorf("SAGE allowed without a decision_id")
		}
		result.Token = &DecisionToken{DomainID: match.DomainID, DecisionID: reply.GetDecisionId()}
	}
	return result, nil
}

func (e *GRPCEnforcer) Commit(ctx context.Context, token DecisionToken) error {
	session := e.domains[token.DomainID]
	if session == nil {
		return fmt.Errorf("SAGE domain %q has no active runtime session", token.DomainID)
	}
	callCtx, cancel := context.WithTimeout(ctx, session.timeout)
	defer cancel()
	_, err := session.client.Commit(callCtx, &pb.CommitRequest{DomainId: token.DomainID, DecisionId: token.DecisionID})
	return err
}

func (e *GRPCEnforcer) Abort(ctx context.Context, token DecisionToken) error {
	session := e.domains[token.DomainID]
	if session == nil {
		return fmt.Errorf("SAGE domain %q has no active runtime session", token.DomainID)
	}
	callCtx, cancel := context.WithTimeout(ctx, session.timeout)
	defer cancel()
	_, err := session.client.Abort(callCtx, &pb.AbortRequest{DomainId: token.DomainID, DecisionId: token.DecisionID})
	return err
}

func (e *GRPCEnforcer) Close() error {
	if e == nil {
		return nil
	}
	var first error
	for _, session := range e.sessions {
		if session.close != nil {
			if err := session.close(); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}
