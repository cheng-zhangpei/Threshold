package consensus

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

var metaBucket = []byte("meta")
var logBucket = []byte("log")
var resourceBucket = []byte("resources")
var receiptBucket = []byte("receipts")

type disk struct{ db *bolt.DB }

type image struct {
	Resources   map[string][]byte `json:"resources"`
	Receipts    map[string][]byte `json:"receipts"`
	ConfVersion uint64            `json:"conf_version"`
}

// 成员版本是最近一次已应用 ConfChange 的日志索引，不随普通命令增长。
// 老库没有标记时，从已有成员回执恢复；没有成员写入历史则从 0 开始。
func readConfVersion(tx *bolt.Tx) (uint64, error) {
	if raw := tx.Bucket(metaBucket).Get([]byte("conf_version")); raw != nil {
		if len(raw) != 8 {
			return 0, fmt.Errorf("consensus: invalid conf version")
		}
		return binary.BigEndian.Uint64(raw), nil
	}
	var version uint64
	err := tx.Bucket(receiptBucket).ForEach(func(k, v []byte) error {
		if !strings.HasPrefix(string(k), "membership:") {
			return nil
		}
		var r Result
		if err := json.Unmarshal(v, &r); err != nil {
			return err
		}
		if r.Index > version {
			version = r.Index
		}
		return nil
	})
	return version, err
}

func openDisk(path, group string, id uint64) (*disk, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	d := &disk{db: db}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{metaBucket, logBucket, resourceBucket, receiptBucket} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		m := tx.Bucket(metaBucket)
		identity, _ := json.Marshal(struct {
			Group string
			ID    uint64
		}{group, id})
		if old := m.Get([]byte("identity")); old != nil && string(old) != string(identity) {
			return fmt.Errorf("consensus: persisted group/node identity mismatch")
		}
		return m.Put([]byte("identity"), identity)
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return d, nil
}

func indexKey(index uint64) []byte {
	raw := make([]byte, 8)
	binary.BigEndian.PutUint64(raw, index)
	return raw
}

func readIndex(tx *bolt.Tx) (uint64, error) {
	raw := tx.Bucket(metaBucket).Get([]byte("applied"))
	if raw == nil {
		return 0, nil
	}
	if len(raw) != 8 {
		return 0, fmt.Errorf("consensus: invalid applied marker")
	}
	return binary.BigEndian.Uint64(raw), nil
}

func capture(tx *bolt.Tx) ([]byte, error) {
	i := image{Resources: map[string][]byte{}, Receipts: map[string][]byte{}}
	var err error
	i.ConfVersion, err = readConfVersion(tx)
	if err != nil {
		return nil, err
	}
	for name, dst := range map[string]map[string][]byte{string(resourceBucket): i.Resources, string(receiptBucket): i.Receipts} {
		if err := tx.Bucket([]byte(name)).ForEach(func(k, v []byte) error { dst[string(k)] = append([]byte(nil), v...); return nil }); err != nil {
			return nil, err
		}
	}
	return json.Marshal(i)
}

func restoreImage(tx *bolt.Tx, raw []byte) error {
	var i image
	if err := json.Unmarshal(raw, &i); err != nil {
		return fmt.Errorf("consensus snapshot: %w", err)
	}
	if i.Resources == nil || i.Receipts == nil {
		return fmt.Errorf("consensus snapshot: missing state")
	}
	for name, values := range map[string]map[string][]byte{string(resourceBucket): i.Resources, string(receiptBucket): i.Receipts} {
		if err := tx.DeleteBucket([]byte(name)); err != nil {
			return err
		}
		b, err := tx.CreateBucket([]byte(name))
		if err != nil {
			return err
		}
		for k, v := range values {
			if err := b.Put([]byte(k), v); err != nil {
				return err
			}
		}
	}
	// 旧快照未携带版本时，从恢复后的回执恢复，避免沿用接收节点的旧标记。
	version := i.ConfVersion
	if version == 0 {
		if err := tx.Bucket(metaBucket).Delete([]byte("conf_version")); err != nil {
			return err
		}
		var err error
		version, err = readConfVersion(tx)
		if err != nil {
			return err
		}
	}
	return tx.Bucket(metaBucket).Put([]byte("conf_version"), indexKey(version))
}

// load builds a checkpoint at the atomically persisted applied index, retaining
// any suffix that was durable but not yet applied at the moment of a crash.
func (d *disk) load() (*raft.MemoryStorage, uint64, bool, error) {
	ms := raft.NewMemoryStorage()
	var applied uint64
	var initialized bool
	err := d.db.View(func(tx *bolt.Tx) error {
		m := tx.Bucket(metaBucket)
		var hs pb.HardState
		if raw := m.Get([]byte("hard")); raw != nil {
			initialized = true
			if err := hs.Unmarshal(raw); err != nil {
				return err
			}
		}
		var errIndex error
		applied, errIndex = readIndex(tx)
		if errIndex != nil {
			return errIndex
		}
		if applied > hs.Commit {
			return fmt.Errorf("consensus: applied exceeds durable commit")
		}
		if applied > 0 {
			var cs pb.ConfState
			if err := cs.Unmarshal(m.Get([]byte("conf"))); err != nil {
				return err
			}
			if len(cs.Voters) == 0 {
				return fmt.Errorf("consensus: missing committed voters")
			}
			term := m.Get([]byte("applied_term"))
			if len(term) != 8 {
				return fmt.Errorf("consensus: missing applied term")
			}
			data, err := capture(tx)
			if err != nil {
				return err
			}
			if err := ms.ApplySnapshot(pb.Snapshot{Data: data, Metadata: pb.SnapshotMetadata{Index: applied, Term: binary.BigEndian.Uint64(term), ConfState: cs}}); err != nil {
				return err
			}
		}
		var entries []pb.Entry
		c := tx.Bucket(logBucket).Cursor()
		for k, v := c.Seek(indexKey(applied + 1)); k != nil; k, v = c.Next() {
			var entry pb.Entry
			if err := entry.Unmarshal(v); err != nil {
				return err
			}
			if len(k) != 8 || binary.BigEndian.Uint64(k) != entry.Index || entry.Index != applied+uint64(len(entries))+1 {
				return fmt.Errorf("consensus: corrupt or noncontiguous durable log")
			}
			entries = append(entries, entry)
		}
		if hs.Commit > applied+uint64(len(entries)) {
			return fmt.Errorf("consensus: durable commit exceeds log tail")
		}
		if err := ms.Append(entries); err != nil {
			return err
		}
		return ms.SetHardState(hs)
	})
	return ms, applied, initialized, err
}

// saveReady commits log truncation, entries and HardState in one fsynced Bolt
// transaction BEFORE any corresponding message leaves this replica.
func (d *disk) saveReady(rd raft.Ready) error {
	return d.db.Update(func(tx *bolt.Tx) error {
		m, logs := tx.Bucket(metaBucket), tx.Bucket(logBucket)
		if !raft.IsEmptySnap(rd.Snapshot) {
			applied, err := readIndex(tx)
			if err != nil {
				return err
			}
			if rd.Snapshot.Metadata.Index <= applied {
				return fmt.Errorf("consensus: stale snapshot")
			}
			if err := restoreImage(tx, rd.Snapshot.Data); err != nil {
				return err
			}
			if err := m.Put([]byte("applied"), indexKey(rd.Snapshot.Metadata.Index)); err != nil {
				return err
			}
			if err := m.Put([]byte("applied_term"), indexKey(rd.Snapshot.Metadata.Term)); err != nil {
				return err
			}
			cs, err := rd.Snapshot.Metadata.ConfState.Marshal()
			if err != nil {
				return err
			}
			if err := m.Put([]byte("conf"), cs); err != nil {
				return err
			}
			// A received snapshot replaces the local log prefix AND suffix.
			if err := tx.DeleteBucket(logBucket); err != nil {
				return err
			}
			var errCreate error
			logs, errCreate = tx.CreateBucket(logBucket)
			if errCreate != nil {
				return errCreate
			}
		}
		if len(rd.Entries) > 0 {
			c := logs.Cursor()
			for k, _ := c.Seek(indexKey(rd.Entries[0].Index)); k != nil; k, _ = c.Next() {
				if err := c.Delete(); err != nil {
					return err
				}
			}
			for _, e := range rd.Entries {
				raw, err := e.Marshal()
				if err != nil {
					return err
				}
				if err := logs.Put(indexKey(e.Index), raw); err != nil {
					return err
				}
			}
		}
		if !raft.IsEmptyHardState(rd.HardState) {
			raw, err := rd.HardState.Marshal()
			if err != nil {
				return err
			}
			return m.Put([]byte("hard"), raw)
		}
		return nil
	})
}

// apply is deterministic and atomic with its applied marker and dedup receipt.
// Expected conflicts are committed business results, not storage failures.
func (d *disk) apply(e pb.Entry, cs *pb.ConfState, requestID string, command *Command) error {
	return d.db.Update(func(tx *bolt.Tx) error {
		applied, err := readIndex(tx)
		if err != nil {
			return err
		}
		if e.Index != applied+1 {
			return fmt.Errorf("consensus: noncontiguous apply index %d", e.Index)
		}
		m := tx.Bucket(metaBucket)
		if command != nil {
			if err := command.validate(); err != nil {
				return err
			}
			r := Result{Index: e.Index, Digest: digest(e.Data), Code: "ok"}
			b := tx.Bucket(receiptBucket)
			if old := b.Get([]byte("command:" + command.RequestID)); old == nil {
				resources := tx.Bucket(resourceBucket)
				key := resourceKey(command.Resource, command.Key)
				var current Resource
				if raw := resources.Get(key); raw != nil {
					if err := json.Unmarshal(raw, &current); err != nil {
						return err
					}
				}
				r.Version = current.Version
				if current.Version != command.ExpectedVersion {
					r.Code = "version_conflict"
				} else {
					r.Version++
					if command.Resource == "runtime_config" {
						// 回执只保存公开摘要，不复制可能含凭据的配置正文。
						var meta struct {
							SHA256    string `json:"sha256"`
							AppliedAt int64  `json:"applied_at"`
						}
						if json.Unmarshal(command.Value, &meta) == nil {
							r.ConfigSHA256, r.ConfigTime = meta.SHA256, meta.AppliedAt
						}
					}
					next, err := json.Marshal(Resource{Version: r.Version, Value: command.Value, Deleted: command.Delete})
					if err != nil {
						return err
					}
					if err := resources.Put(key, next); err != nil {
						return err
					}
				}
				raw, err := json.Marshal(r)
				if err != nil {
					return err
				}
				if err := b.Put([]byte("command:"+command.RequestID), raw); err != nil {
					return err
				}
			}
		}
		if cs != nil {
			if err := m.Put([]byte("conf_version"), indexKey(e.Index)); err != nil {
				return err
			}
			id, endpoint, removed, err := memberEndpoint(e)
			if err != nil {
				return err
			}
			if id != 0 {
				raw, err := json.Marshal(Resource{Version: e.Index, Value: []byte(endpoint), Deleted: removed})
				if err != nil {
					return err
				}
				if err := tx.Bucket(resourceBucket).Put(resourceKey("_member", strconv.FormatUint(id, 10)), raw); err != nil {
					return err
				}
			}
			raw, err := cs.Marshal()
			if err != nil {
				return err
			}
			if err := m.Put([]byte("conf"), raw); err != nil {
				return err
			}
			if requestID != "" {
				raw, err := json.Marshal(Result{Index: e.Index, Code: "ok", Digest: digest(e.Data)})
				if err != nil {
					return err
				}
				if err := tx.Bucket(receiptBucket).Put([]byte("membership:"+requestID), raw); err != nil {
					return err
				}
			}
		}
		if err := m.Put([]byte("applied_term"), indexKey(e.Term)); err != nil {
			return err
		}
		return m.Put([]byte("applied"), indexKey(e.Index))
	})
}

// compact never removes an unapplied entry. Bolt recycles pages; it does not
// shrink the physical file, and receipts intentionally survive dedup retries.
func (d *disk) compact(index uint64) error {
	return d.db.Update(func(tx *bolt.Tx) error {
		applied, err := readIndex(tx)
		if err != nil {
			return err
		}
		if index > applied {
			return fmt.Errorf("cannot compact unapplied log")
		}
		c := tx.Bucket(logBucket).Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			if len(k) != 8 {
				return fmt.Errorf("corrupt log key")
			}
			if binary.BigEndian.Uint64(k) > index {
				break
			}
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
}
