package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"Threshold/pkg/storage"
	"Threshold/pkg/types"
	"Threshold/server/admin"
	"Threshold/server/consensus"
	"Threshold/server/fingerprint"
	"Threshold/server/token"
	"github.com/google/uuid"
)

// Cluster materializes authoritative Raft resources into replica-local caches.
// No cache is a serving proof: Sync always establishes a quorum barrier first.
type Cluster struct {
	Group             *consensus.Group
	Host              *consensus.Host
	Runtime           *RuntimeConfigManager
	Fingerprint       *fingerprint.Tree
	Admin             *admin.Store
	Tokens            *token.Store
	applyMu           sync.Mutex
	applied           uint64
	versions          map[string]uint64
	fingerprintDigest string
	seed              []byte
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	lastError         string
	propose           func(context.Context, consensus.Command) (consensus.Result, error)
}

func StartCluster(group *consensus.Group, host *consensus.Host, manager *RuntimeConfigManager, fp *fingerprint.Tree, a *admin.Store, t *token.Store, proposer ...func(context.Context, consensus.Command) (consensus.Result, error)) *Cluster {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Cluster{Group: group, Host: host, Runtime: manager, Fingerprint: fp, Admin: a, Tokens: t, versions: map[string]uint64{}, ctx: ctx, cancel: cancel, seed: manager.CommittedSeed().Value}
	c.propose = group.Propose
	if len(proposer) > 0 {
		c.propose = proposer[0]
	}
	manager.BindConsensus(func(ctx context.Context, version uint64, raw []byte) (storage.VersionedValue, error) {
		r, err := c.propose(ctx, consensus.Command{RequestID: uuid.NewString(), Resource: "runtime_config", Key: "current", ExpectedVersion: version, Value: raw})
		if err != nil {
			return storage.VersionedValue{}, err
		}
		if r.Code != "ok" {
			return storage.VersionedValue{}, storage.ErrVersionConflict
		}
		return storage.VersionedValue{Version: r.Version, Value: append([]byte(nil), raw...)}, nil
	})
	c.wg.Add(1)
	host.SetReadiness(c.Sync)
	go c.loop()
	return c
}

func (c *Cluster) loop() {
	defer c.wg.Done()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-tick.C:
			status, err := c.Group.Status()
			if err != nil {
				continue
			}
			if status.ID == status.Lead {
				seed, err := c.Group.LocalResource("runtime_config", "current")
				if err == nil && seed.Version == 0 {
					ctx, cancel := context.WithTimeout(c.ctx, time.Second)
					_, err = c.propose(ctx, consensus.Command{RequestID: "bootstrap-runtime", Resource: "runtime_config", Key: "current", Value: c.seed})
					cancel()
					if err != nil {
						continue
					}
				}
			}
			if _, err := c.materialize(); err != nil {
				if c.lastError != err.Error() {
					log.Printf("[control_plane] materialization unavailable: %v", err)
					c.lastError = err.Error()
				}
			} else {
				c.lastError = ""
			}
		}
	}
}

func (c *Cluster) materialize() (uint64, error) {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	s, err := c.Group.Status()
	if err != nil {
		return 0, err
	}
	if c.applied != 0 && s.Applied == c.applied {
		return c.applied, nil
	}
	index, resources, err := c.Group.LocalSnapshot()
	if err != nil {
		return 0, err
	}
	runtime := resources["runtime_config"]["current"]
	if runtime.Version == 0 {
		return 0, fmt.Errorf("cluster runtime bootstrap not committed")
	}
	if c.versions["runtime"] != runtime.Version {
		if err := c.Runtime.InstallCommitted(c.ctx, storage.VersionedValue{Version: runtime.Version, Value: runtime.Value}); err != nil {
			return 0, err
		}
		c.versions["runtime"] = runtime.Version
	}
	var devices []types.DeviceFingerprint
	// Marshal the version/tombstone set to detect actual changes. Request
	// traffic must not rewrite the whole tree on every serving barrier.
	fpRaw, err := json.Marshal(resources["fingerprint"])
	if err != nil {
		return 0, err
	}
	if string(fpRaw) != c.fingerprintDigest {
		for _, r := range resources["fingerprint"] {
			if r.Deleted {
				continue
			}
			var device types.DeviceFingerprint
			if err := json.Unmarshal(r.Value, &device); err != nil {
				return 0, err
			}
			devices = append(devices, device)
		}
		if err := c.Fingerprint.ReplaceCommitted(devices); err != nil {
			return 0, err
		}
		c.fingerprintDigest = string(fpRaw)
	}
	for key, r := range resources["admin"] {
		if r.Deleted {
			return 0, fmt.Errorf("admin deletion not supported")
		}
		if c.versions["admin:"+key] == r.Version {
			continue
		}
		var credential admin.Credential
		if err := json.Unmarshal(r.Value, &credential); err != nil {
			return 0, err
		}
		if err := c.Admin.InstallCredential(credential); err != nil {
			return 0, err
		}
		c.versions["admin:"+key] = r.Version
	}
	for key, r := range resources["admin_token"] {
		if c.versions["token:"+key] == r.Version {
			continue
		}
		if r.Deleted {
			err = c.Tokens.Revoke(key)
		} else {
			var entry token.Entry
			if err = json.Unmarshal(r.Value, &entry); err == nil {
				err = c.Tokens.Install(entry)
			}
		}
		if err != nil {
			return 0, err
		}
		c.versions["token:"+key] = r.Version
	}
	for key, r := range resources["device_auth"] {
		if c.versions["auth:"+key] == r.Version {
			continue
		}
		var mode admin.DeviceAuthRecord
		if err := json.Unmarshal(r.Value, &mode); err != nil {
			return 0, err
		}
		if err := c.Admin.SetDeviceAuthMode(key, mode.AuthMode); err != nil {
			return 0, err
		}
		c.versions["auth:"+key] = r.Version
	}
	c.applied = index
	return index, nil
}

func (c *Cluster) Sync(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if !c.Group.IsMember() {
		return fmt.Errorf("node is not a committed cluster member")
	}
	index, err := c.Host.Barrier(ctx)
	if err != nil {
		return fmt.Errorf("cluster quorum unavailable: %w", err)
	}
	for {
		// Only the background worker performs potentially slow plugin reloads.
		// Admission waits for publication without blocking on its mutex, so a
		// broken plugin cannot defeat the request/readiness deadline.
		var local uint64
		if c.applyMu.TryLock() {
			local = c.applied
			c.applyMu.Unlock()
		}
		if local >= index {
			if !c.Group.IsMember() {
				return fmt.Errorf("node removed from cluster")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}
func (c *Cluster) Gate(device string) error {
	ctx, cancel := context.WithTimeout(c.ctx, 2500*time.Millisecond)
	defer cancel()
	if err := c.Sync(ctx); err != nil {
		return err
	}
	if device != "" && !c.Fingerprint.HasUUID(device) {
		return fmt.Errorf("cluster device registration revoked")
	}
	return nil
}
func (c *Cluster) Mutate(ctx context.Context, resource, key string, expected uint64, value []byte, remove bool) error {
	r, err := c.propose(ctx, consensus.Command{RequestID: uuid.NewString(), Resource: resource, Key: key, ExpectedVersion: expected, Value: value, Delete: remove})
	if err != nil {
		return err
	}
	if r.Code != "ok" {
		return storage.ErrVersionConflict
	}
	return c.Sync(ctx)
}
func (c *Cluster) Version(resource, key string) (uint64, error) {
	r, err := c.Group.LocalResource(resource, key)
	return r.Version, err
}
func (c *Cluster) Close() { c.cancel(); c.wg.Wait() }
