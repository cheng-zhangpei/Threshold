package portrait

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"Threshold/pkg/storage"
)

const (
	agentProfilePrefix           = "agent/profile/v1/"
	maxAgentIdentityBytes        = 256
	maxAgentProfileBytes         = 4096
	maxAgentCounter       uint64 = 1_000_000_000_000
)

// AgentProfile 是语义层画像快照，与连接层 ConnectionSummary 共用画像桶，
// 但具有独立键空间。本轮只提供存取能力，不根据消息中的自称身份自动建档，
// 也不把这些计数直接解释为封禁结论。
type AgentProfile struct {
	TenantID      string    `json:"tenant_id"`
	AgentID       string    `json:"agent_id"`
	Conversations uint64    `json:"conversations"`
	Messages      uint64    `json:"messages"`
	ToolCalls     uint64    `json:"tool_calls"`
	Alerts        uint64    `json:"alerts"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

func validateAgentIdentity(id string) error {
	if len(id) == 0 || len(id) > maxAgentIdentityBytes || !utf8.ValidString(id) || strings.TrimSpace(id) != id {
		return fmt.Errorf("agent identity must be valid UTF-8 with 1..%d bytes and no surrounding whitespace", maxAgentIdentityBytes)
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return fmt.Errorf("agent identity contains control characters")
		}
	}
	return nil
}

// 每段独立做无填充 base64url 编码，避免租户/Agent 中的斜杠与分隔符改变键结构。
// 编码后的新键不含 |，而历史连接键必含 |，因此两类数据不会覆盖彼此。
func agentProfileKey(tenantID, agentID string) ([]byte, error) {
	if err := validateAgentIdentity(tenantID); err != nil {
		return nil, err
	}
	if err := validateAgentIdentity(agentID); err != nil {
		return nil, err
	}
	encode := base64.RawURLEncoding.EncodeToString
	return []byte(agentProfilePrefix + encode([]byte(tenantID)) + "/" + encode([]byte(agentID))), nil
}

// 只识别完整、规范编码且身份合法的新命名空间键；不能仅按前缀跳过，
// 否则恰好以该前缀开头的历史连接证据损坏时可能被恢复过程静默忽略。
func isAgentProfileKey(key []byte) bool {
	if !bytes.HasPrefix(key, []byte(agentProfilePrefix)) {
		return false
	}
	parts := strings.Split(string(key[len(agentProfilePrefix):]), "/")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if len(part) > base64.RawURLEncoding.EncodedLen(maxAgentIdentityBytes) {
			return false
		}
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || validateAgentIdentity(string(decoded)) != nil || base64.RawURLEncoding.EncodeToString(decoded) != part {
			return false
		}
	}
	return true
}

func validateAgentProfile(tenantID, agentID string, p *AgentProfile) error {
	if p == nil {
		return fmt.Errorf("agent profile is nil")
	}
	if p.TenantID != tenantID || p.AgentID != agentID {
		return fmt.Errorf("agent profile identity does not match trusted binding")
	}
	for _, n := range []uint64{p.Conversations, p.Messages, p.ToolCalls, p.Alerts} {
		if n > maxAgentCounter {
			return fmt.Errorf("agent profile counter exceeds limit")
		}
	}
	for _, ts := range []time.Time{p.FirstSeenAt, p.LastSeenAt} {
		if ts.IsZero() || ts.Year() < 1970 || ts.Year() > 9999 {
			return fmt.Errorf("agent profile timestamp out of range")
		}
	}
	if p.LastSeenAt.Before(p.FirstSeenAt) {
		return fmt.Errorf("agent profile last_seen_at precedes first_seen_at")
	}
	return nil
}

// PutAgentProfile 由调用方提供可信租户/Agent 绑定，并原子替换该身份的完整快照。
// 重复保存同一快照不会累加计数；并发调用采用最后提交者覆盖，不提供读改写聚合。
// 这不是授权接口，调用方不能直接把未验证的 Agent 消息字段作为这两个参数。
func (s *Store) PutAgentProfile(tenantID, agentID string, p *AgentProfile) error {
	key, err := agentProfileKey(tenantID, agentID)
	if err != nil {
		return err
	}
	if err := validateAgentProfile(tenantID, agentID, p); err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal agent profile: %w", err)
	}
	if len(data) > maxAgentProfileBytes {
		return fmt.Errorf("agent profile exceeds size limit")
	}
	return s.store.Update(func(tx storage.Tx) error { return tx.Put(storage.BucketPortraits, key, data) })
}

// GetAgentProfile 不存在时返回 nil,nil；损坏数据、未知字段和身份错位均返回错误，
// 不伪造“干净画像”。结果是独立反序列化的快照，修改它不会修改已存储内容。
func (s *Store) GetAgentProfile(tenantID, agentID string) (*AgentProfile, error) {
	key, err := agentProfileKey(tenantID, agentID)
	if err != nil {
		return nil, err
	}
	var result *AgentProfile
	err = s.store.View(func(tx storage.Tx) error {
		data, err := tx.Get(storage.BucketPortraits, key)
		if errors.Is(err, storage.ErrKeyNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if data == nil {
			return nil
		}
		if len(data) == 0 || len(data) > maxAgentProfileBytes {
			return fmt.Errorf("corrupt agent profile size")
		}
		var profile AgentProfile
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&profile); err != nil {
			return fmt.Errorf("corrupt agent profile: %w", err)
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return fmt.Errorf("corrupt agent profile trailing data")
		}
		if err := validateAgentProfile(tenantID, agentID, &profile); err != nil {
			return fmt.Errorf("corrupt agent profile: %w", err)
		}
		result = &profile
		return nil
	})
	return result, err
}
