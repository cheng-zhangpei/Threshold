package controlplane

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"Threshold/server/consensus"
)

func TestClusterGateDeadlineDoesNotWaitOnSlowMaterializationLock(t *testing.T) {
	g, err := consensus.Open(consensus.Config{ID: 1, GroupID: "gate", Path: filepath.Join(t.TempDir(), "raft.db"), Peers: []uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.Campaign(); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h, err := consensus.StartHost(g, consensus.HostConfig{Listen: addr, Peers: map[uint64]string{1: addr}, Secret: "gate-test-secret-at-least-thirty-two-bytes", GroupID: "gate", Tick: 20 * time.Millisecond, AllowLoopbackPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	c := &Cluster{Group: g, Host: h}
	// Represents a plugin Reload blocked while the background worker owns
	// publication. Admission must return a timeout, not wait for that worker.
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := c.Sync(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("gate did not honor timeout", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatal("gate waited on publication mutex", elapsed)
	}
}
