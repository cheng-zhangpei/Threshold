package consensus

import (
	"encoding/json"
	"fmt"
	"strconv"

	pb "go.etcd.io/raft/v3/raftpb"
)

// The address is a committed transport fact, not a YAML-only hint. Keeping it
// in the same entry as ConfState makes joining peers discoverable after restart.
type membershipContext struct {
	RequestID string `json:"request_id"`
	Endpoint  string `json:"endpoint,omitempty"`
}

func decodeMembershipContext(raw []byte) (membershipContext, error) {
	if len(raw) > 0 && raw[0] == '{' {
		var c membershipContext
		err := json.Unmarshal(raw, &c)
		return c, err
	}
	return membershipContext{RequestID: string(raw)}, nil
}

func memberEndpoint(e pb.Entry) (uint64, string, bool, error) {
	if e.Type != pb.EntryConfChangeV2 {
		return 0, "", false, nil
	}
	var cc pb.ConfChangeV2
	if err := cc.Unmarshal(e.Data); err != nil {
		return 0, "", false, err
	}
	c, err := decodeMembershipContext(cc.Context)
	if err != nil {
		return 0, "", false, err
	}
	if len(cc.Changes) != 1 {
		return 0, "", false, fmt.Errorf("expected one membership change")
	}
	change := cc.Changes[0]
	if change.Type == pb.ConfChangeRemoveNode {
		return change.NodeID, "", true, nil
	}
	if c.Endpoint != "" {
		return change.NodeID, c.Endpoint, false, nil
	}
	return 0, "", false, nil
}

func (g *Group) MemberEndpoint(id uint64) (Resource, error) {
	return g.LocalResource("_member", strconv.FormatUint(id, 10))
}
