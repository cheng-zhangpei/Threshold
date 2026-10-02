package sageadapter

import (
	"context"
	"testing"

	pb "Threshold/pkg/proto/pb"
	"google.golang.org/grpc"
)

type fakeSAGEClient struct {
	lastManifest string
	lastDecision *pb.DecideRequest
	commits      int
	aborts       int
}

func (f *fakeSAGEClient) LoadDomain(_ context.Context, req *pb.LoadDomainRequest, _ ...grpc.CallOption) (*pb.DomainStatus, error) {
	f.lastManifest = req.GetManifestYaml()
	return &pb.DomainStatus{DomainId: "support-domain", DomainVersion: "v1", VerificationStatus: "VERIFIED"}, nil
}
func (f *fakeSAGEClient) GetDomainStatus(context.Context, *pb.GetDomainStatusRequest, ...grpc.CallOption) (*pb.DomainStatus, error) {
	return &pb.DomainStatus{DomainId: "support-domain", DomainVersion: "v1", VerificationStatus: "VERIFIED"}, nil
}
func (f *fakeSAGEClient) Decide(_ context.Context, req *pb.DecideRequest, _ ...grpc.CallOption) (*pb.DecisionReply, error) {
	f.lastDecision = req
	return &pb.DecisionReply{DomainId: "support-domain", DomainVersion: "v1", DecisionId: "decision-1",
		Allowed: true, Reason: "allow", MatchedAction: "ops/send_slack"}, nil
}
func (f *fakeSAGEClient) Commit(context.Context, *pb.CommitRequest, ...grpc.CallOption) (*pb.CommitReply, error) {
	f.commits++
	return &pb.CommitReply{StateVersion: 2}, nil
}
func (f *fakeSAGEClient) Abort(context.Context, *pb.AbortRequest, ...grpc.CallOption) (*pb.AbortReply, error) {
	f.aborts++
	return &pb.AbortReply{}, nil
}

func TestAdapterMapsGenericPluginContractToSAGE(t *testing.T) {
	sage := &fakeSAGEClient{}
	server, err := New(sage)
	if err != nil {
		t.Fatal(err)
	}
	configured, err := server.Configure(context.Background(), &pb.PluginConfigureRequest{InstanceId: "sage-support",
		Generation: "v1", ConfigFormat: "yaml", Configuration: []byte("domain_id: support-domain\ndomain_version: v1\n")})
	if err != nil || !configured.GetReady() {
		t.Fatalf("configured=%#v err=%v", configured, err)
	}
	decision, err := server.Decide(context.Background(), &pb.PluginDecisionRequest{InstanceId: "sage-support", ExpectedGeneration: "v1",
		Context: &pb.PluginRequestContext{AppId: "support"}, Operation: &pb.PluginOperation{Namespace: "ops", Name: "send_slack",
			Method: "POST", Path: "/v1/support/send", ParametersJson: `{"channel":"external"}`, BodyJson: `{"channel":"external"}`}})
	if err != nil || decision.GetDecision() != pb.PluginDecision_PLUGIN_DECISION_ALLOW || decision.GetTransactionId() == "" {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
	if sage.lastManifest == "" || sage.lastDecision.GetAgent() != "ops" || sage.lastDecision.GetTool() != "send_slack" {
		t.Fatalf("manifest=%q decision=%#v", sage.lastManifest, sage.lastDecision)
	}
	if _, err := server.Commit(context.Background(), &pb.PluginFinalizeRequest{InstanceId: "sage-support", ExpectedGeneration: "v1", TransactionId: "decision-1"}); err != nil {
		t.Fatal(err)
	}
	if sage.commits != 1 || sage.aborts != 0 {
		t.Fatalf("commits=%d aborts=%d", sage.commits, sage.aborts)
	}
}

func TestAdapterRejectsGenerationMismatch(t *testing.T) {
	server, _ := New(&fakeSAGEClient{})
	configured, err := server.Configure(context.Background(), &pb.PluginConfigureRequest{InstanceId: "sage-support", Generation: "v2",
		Configuration: []byte("domain_id: support-domain\ndomain_version: v1\n")})
	if err != nil || configured.GetReady() {
		t.Fatalf("configured=%#v err=%v", configured, err)
	}
}
