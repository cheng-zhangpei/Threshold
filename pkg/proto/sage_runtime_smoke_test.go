package proto_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "Threshold/pkg/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// TestSageRuntimeWireContract is intentionally an external-process test: it
// validates the Go client against the Python runtime, rather than duplicating
// SAGE semantics in Go.  It is skipped unless SAGE_RUNTIME_SMOKE=1 is set so
// the normal Threshold unit suite never needs Python or SAGE installed.
func TestSageRuntimeWireContract(t *testing.T) {
	if os.Getenv("SAGE_RUNTIME_SMOKE") != "1" {
		t.Skip("set SAGE_RUNTIME_SMOKE=1 with a running SAGE Runtime to enable")
	}
	address := os.Getenv("SAGE_RUNTIME_ADDR")
	if address == "" {
		address = "127.0.0.1:50061"
	}
	manifestPath := os.Getenv("SAGE_DOMAIN_MANIFEST")
	if manifestPath == "" {
		manifestPath = filepath.Clean(`A:\personal_project\SAGE\sage\runtime\examples\support_domain.yaml`)
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read domain manifest: %v", err)
	}

	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial SAGE Runtime: %v", err)
	}
	defer conn.Close()
	client := pb.NewSageRuntimeClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status, err := client.LoadDomain(ctx, &pb.LoadDomainRequest{ManifestYaml: string(manifest), VerifyMaxStates: 100000})
	if err != nil {
		t.Fatalf("LoadDomain: %v", err)
	}
	if status.GetVerificationStatus() != "VERIFIED" {
		t.Fatalf("unexpected domain status: %s (%s)", status.GetVerificationStatus(), status.GetVerificationDetail())
	}

	readParams, _ := json.Marshal(map[string]any{"ticket_id": "T1"})
	read, err := client.Decide(ctx, &pb.DecideRequest{DomainId: status.GetDomainId(), ExpectedDomainVersion: status.GetDomainVersion(), Agent: "support", Tool: "read_ticket", ParamsJson: string(readParams)})
	if err != nil || !read.GetAllowed() {
		t.Fatalf("read_ticket should be allowed, response=%v err=%v", read, err)
	}
	if _, err = client.Commit(ctx, &pb.CommitRequest{DomainId: status.GetDomainId(), DecisionId: read.GetDecisionId()}); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	writeParams, _ := json.Marshal(map[string]any{"source": "shared.report.T1", "channel": "external"})
	write, err := client.Decide(ctx, &pb.DecideRequest{DomainId: status.GetDomainId(), ExpectedDomainVersion: status.GetDomainVersion(), Agent: "ops", Tool: "send_slack", ParamsJson: string(writeParams)})
	if err != nil {
		t.Fatalf("external send Decide: %v", err)
	}
	if write.GetAllowed() {
		t.Fatalf("tainted external send must be denied: %v", write)
	}
}
