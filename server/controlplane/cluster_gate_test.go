package controlplane

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"Threshold/pkg/config"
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

func TestRelaxedAdmissionDoesNotWeakenManagementAndRejectsBadCache(t *testing.T) {
	g, err := consensus.Open(consensus.Config{ID: 1, GroupID: "modes", Path: filepath.Join(t.TempDir(), "raft.db"), Peers: []uint64{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h, err := consensus.StartHost(g, consensus.HostConfig{Listen: addr, Peers: map[uint64]string{1: addr, 2: "127.0.0.1:1", 3: "127.0.0.1:2"}, Secret: "mode-test-secret-at-least-thirty-two-bytes", GroupID: "modes", Tick: 20 * time.Millisecond, AllowLoopbackPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	c := &Cluster{Group: g, Host: h, ctx: context.Background()}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := c.Admit(ctx); err == nil {
		t.Fatal("uninitialized publication admitted")
	}
	c.publication.Store(&policyPublication{mode: config.ClusterSecurityRelaxed, index: 3})
	if err := c.Admit(ctx); err != nil {
		t.Fatal("relaxed local publication rejected", err)
	}
	if err := c.Sync(ctx); err == nil {
		t.Fatal("management Sync bypassed quorum")
	}
	for _, p := range []*policyPublication{
		{mode: config.ClusterSecurityStrict, index: 3},
		{mode: config.ClusterSecurityRelaxed, index: 0},
		{mode: config.ClusterSecurityRelaxed, index: 3, unavailable: true},
		{mode: "typo", index: 3},
	} {
		c.publication.Store(p)
		if err := c.Admit(ctx); err == nil {
			t.Fatal("unsafe publication admitted", p)
		}
	}
	c.publication.Store(&policyPublication{mode: config.ClusterSecurityRelaxed, index: 3})
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := c.Admit(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored canceled admission", err)
	}
	c.markUnavailable()
	if err := c.Admit(ctx); err == nil {
		t.Fatal("failed materialization admitted")
	}
	c.publication.Store(&policyPublication{mode: config.ClusterSecurityRelaxed, index: 3})
	g.Close()
	if err := c.Admit(ctx); err == nil {
		t.Fatal("stopped group admitted")
	}
}
