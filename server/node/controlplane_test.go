package node

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"Threshold/pkg/sharding"
	"Threshold/server/consensus"
	"Threshold/server/fingerprint"
	"Threshold/server/region"
	pb "go.etcd.io/raft/v3/raftpb"
)

func TestNodeControlPlaneCommitReadAndOwnership(t *testing.T) {
	g, err := consensus.Open(consensus.Config{ID: 1, GroupID: "gateway", Path: filepath.Join(t.TempDir(), "raft.db"), Peers: []uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Campaign(); err != nil {
		t.Fatal(err)
	}
	resolver := sharding.NewSingleRegionResolver()
	rt := &fakeRuntime{}
	n, err := New(Config{NodeID: "node-1", ControlPlane: g}, resolver, []region.Store{&fakeRegion{descriptor: resolver.Descriptor()}}, rt)
	if err != nil {
		g.Close()
		t.Fatal(err)
	}
	defer n.Close()
	r, err := n.MutateControl(context.Background(), consensus.Command{RequestID: "app-create", Resource: "app", Key: "one", Value: []byte(`{"id":"one"}`)})
	if err != nil || r.Code != "ok" {
		t.Fatal(r, err)
	}
	app, err := n.ReadControl(context.Background(), "app", "one")
	if err != nil || app.Version != 1 {
		t.Fatal(app, err)
	}
	if _, err := n.ChangeControlMember(context.Background(), "remove-self", pb.ConfChangeRemoveNode, 1); err == nil {
		t.Fatal("last voter removed")
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := n.ControlStatus(); !errors.Is(err, consensus.ErrStopped) {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil || rt.closed != 1 {
		t.Fatal("lifecycle not idempotent", err, rt.closed)
	}
}

func TestSingleNodeWithoutConsensusDoesNotPretendToReplicate(t *testing.T) {
	n, _ := newTestNode(t, fingerprint.MatchResult{}, nil)
	if _, err := n.MutateControl(context.Background(), consensus.Command{}); !errors.Is(err, ErrConsensusDisabled) {
		t.Fatal(err)
	}
}
