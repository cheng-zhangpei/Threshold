// Package consensus provides one durable Raft group for gateway control-plane
// facts. It does not replicate TCP sessions, connection pools or Runtime code.
package consensus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

var (
	ErrNotLeader           = errors.New("consensus: not leader")
	ErrStopped             = errors.New("consensus: stopped")
	ErrPendingChange       = errors.New("consensus: membership change pending")
	ErrConfVersionConflict = errors.New("consensus: membership version conflict")
)

const MaxCommandBytes = 1 << 20

// Command contains only facts chosen before proposal. Random credentials,
// timestamps and password hashes must be prepared once, never per replica.
// ExpectedVersion is per resource; zero means absent. Delete keeps a versioned
// tombstone so a stale create cannot resurrect a removed security resource.
type Command struct {
	RequestID       string `json:"request_id"`
	Resource        string `json:"resource"`
	Key             string `json:"key"`
	ExpectedVersion uint64 `json:"expected_version"`
	Value           []byte `json:"value,omitempty"`
	Delete          bool   `json:"delete,omitempty"`
}

func (c Command) validate() error {
	if len(c.RequestID) == 0 || len(c.RequestID) > 128 || len(c.Key) == 0 || len(c.Key) > 1024 {
		return fmt.Errorf("consensus: request ID/key missing or too long")
	}
	switch c.Resource {
	case "app", "fingerprint", "admin", "admin_token", "device_auth", "runtime_config", "cross_app_policy":
	default:
		return fmt.Errorf("consensus: unsupported resource %q", c.Resource)
	}
	if c.Delete && len(c.Value) != 0 {
		return fmt.Errorf("consensus: delete must not contain a value")
	}
	if c.ExpectedVersion == ^uint64(0) {
		return fmt.Errorf("consensus: version overflow")
	}
	return nil
}

// Result is a durable receipt, not just an append acknowledgement. A context
// timeout is ambiguous: retry the SAME request ID and payload, or query Receipt.
type Result struct {
	ConfigSHA256 string `json:"config_sha256,omitempty"`
	ConfigTime   int64  `json:"config_time,omitempty"`
	Index        uint64 `json:"index"`
	Version      uint64 `json:"version"`
	Code         string `json:"code"`
	Digest       string `json:"digest"`
}

type Resource struct {
	Version uint64 `json:"version"`
	Value   []byte `json:"value,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func resourceKey(kind, key string) []byte {
	// JSON tuple avoids collisions from separators embedded in caller keys.
	raw, _ := json.Marshal([]string{kind, key})
	return raw
}
