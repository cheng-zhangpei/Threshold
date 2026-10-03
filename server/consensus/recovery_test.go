package consensus

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

func TestReadIndexRequiresQuorum(t *testing.T) {
	n := newNetwork(t)
	n.propose(1, command("readable", "d", 0))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan Resource, 1)
	errs := make(chan error, 1)
	go func() { r, err := n.nodes[1].ReadResource(ctx, "fingerprint", "d"); done <- r; errs <- err }()
	for {
		n.pump()
		select {
		case r := <-done:
			if r.Version != 1 {
				t.Fatal(r)
			}
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
			goto partition
		case <-ctx.Done():
			t.Fatal("read barrier stalled")
		case <-time.After(time.Millisecond):
		}
	}
partition:
	n.isolate(1, true)
	short, stop := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer stop()
	if _, err := n.nodes[1].ReadResource(short, "fingerprint", "d"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("isolated leader returned stale read: %v", err)
	}
}

func TestRecoveryDurableCommittedButNotAppliedSuffix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "suffix.db")
	cfg := Config{ID: 1, GroupID: "suffix", Path: path, Peers: []uint64{1}}
	g, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g.Campaign()
	status, _ := g.Status()
	// This is the exact crash boundary between saveReady and state-machine
	// application: an entry and HardState.Commit are durable, no receipt exists.
	c := command("suffix", "d", 0)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	entry := pb.Entry{Index: status.Commit + 1, Term: status.Term, Type: pb.EntryNormal, Data: raw}
	hs := status.HardState
	hs.Commit = entry.Index
	if err := g.disk.saveReady(raft.Ready{HardState: hs, Entries: []pb.Entry{entry}}); err != nil {
		t.Fatal(err)
	}
	g.Close()
	g, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	res, err := g.LocalResource("fingerprint", "d")
	if err != nil || res.Version != 1 {
		t.Fatal(res, err)
	}
	if receipt, found, err := g.Receipt("suffix"); err != nil || !found || receipt.Index != entry.Index {
		t.Fatal(receipt, found, err)
	}
}

// The subprocess deliberately exits without Group.Close, Bolt.Close or normal
// Go cleanup. This verifies process-crash recovery, not power-loss behavior.
func TestProcessCrashPreservesAcknowledgedWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.db")
	child := exec.Command(os.Args[0], "-test.run=^TestConsensusCrashHelper$")
	child.Env = append(os.Environ(), "THRESHOLD_RAFT_CRASH_FILE="+path)
	if err := child.Run(); err == nil {
		t.Fatal("child unexpectedly exited cleanly")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 17 {
		t.Fatalf("unexpected child result %v", err)
	}
	g, err := Open(Config{ID: 1, GroupID: "crash", Path: path, Peers: []uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	r, err := g.LocalResource("fingerprint", "durable")
	if err != nil || r.Version != 1 {
		t.Fatal(r, err)
	}
	if _, found, err := g.Receipt("crash-write"); err != nil || !found {
		t.Fatal(found, err)
	}
}

func TestConsensusCrashHelper(t *testing.T) {
	path := os.Getenv("THRESHOLD_RAFT_CRASH_FILE")
	if path == "" {
		t.Skip("subprocess helper")
	}
	g, err := Open(Config{ID: 1, GroupID: "crash", Path: path, Peers: []uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Campaign(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Propose(context.Background(), command("crash-write", "durable", 0)); err != nil {
		t.Fatal(err)
	}
	os.Exit(17)
}

func TestCorruptRecoveryMetadataFailsClosed(t *testing.T) {
	for _, damage := range []string{"applied", "conf", "commit"} {
		t.Run(damage, func(t *testing.T) {
			cfg := Config{ID: 1, GroupID: "corrupt", Path: filepath.Join(t.TempDir(), "raft.db"), Peers: []uint64{1}}
			g, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			g.Campaign()
			if _, err := g.Propose(context.Background(), command("before-corruption", "d", 0)); err != nil {
				t.Fatal(err)
			}
			err = g.disk.db.Update(func(tx *bolt.Tx) error {
				m := tx.Bucket(metaBucket)
				switch damage {
				case "applied":
					return m.Put([]byte("applied"), []byte{1})
				case "conf":
					return m.Delete([]byte("conf"))
				default:
					var hs pb.HardState
					if err := hs.Unmarshal(m.Get([]byte("hard"))); err != nil {
						return err
					}
					hs.Commit += 100
					raw, err := hs.Marshal()
					if err != nil {
						return err
					}
					return m.Put([]byte("hard"), raw)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			g.Close()
			if bad, err := Open(cfg); err == nil {
				bad.Close()
				t.Fatal("corrupt recovery accepted")
			}
		})
	}
}
