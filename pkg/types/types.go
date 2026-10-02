package types

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"
)

type RiskLevel int

const (
	L0 RiskLevel = iota
	L1
	L2
	L3
)

type Action int

const (
	ALLOW Action = iota
	AUDIT
	ALERT
	THROTTLE
	BLOCK
	BLOCK_DEVICE
	BLOCK_LOGIN
	BLOCK_WRITE_OPS
	REQUIRE_2FA
	QUARANTINE_AND_ALERT
	BLACKLIST_DEVICE
)

var actionNames = [...]string{
	ALLOW:                "ALLOW",
	AUDIT:                "AUDIT",
	ALERT:                "ALERT",
	THROTTLE:             "THROTTLE",
	BLOCK:                "BLOCK",
	BLOCK_DEVICE:         "BLOCK_DEVICE",
	BLOCK_LOGIN:          "BLOCK_LOGIN",
	BLOCK_WRITE_OPS:      "BLOCK_WRITE_OPS",
	REQUIRE_2FA:          "REQUIRE_2FA",
	QUARANTINE_AND_ALERT: "QUARANTINE_AND_ALERT",
	BLACKLIST_DEVICE:     "BLACKLIST_DEVICE",
}

func (a Action) String() string {
	if int(a) >= 0 && int(a) < len(actionNames) {
		return actionNames[a]
	}
	return fmt.Sprintf("Action(%d)", int(a))
}

// AllowsEffect is the single fail-closed interpretation used before a request
// reaches a backend. Only decisions that explicitly permit the effect return
// true; challenge, throttle and every blocking variant stop the request.
func (a Action) AllowsEffect() bool {
	switch a {
	case ALLOW, AUDIT, ALERT, QUARANTINE_AND_ALERT:
		return true
	default:
		return false
	}
}

type Decision struct {
	Action Action
	Reason string
	RuleID string
}

type DeviceFingerprint struct {
	UUID     *string
	OS       *string
	IP       *string
	Port     *string
	Protocol *string
	Reserved *string
}

type EventRecord struct {
	OpType    string
	Timestamp time.Time
}

type ConnectionContext struct {
	mu             sync.RWMutex
	ConnectionID   string
	UserID         string
	DeviceUUID     string
	ConnectedAt    time.Time
	EndedAt        time.Time
	IP             string
	OSType         string
	Events         []EventRecord
	TriggeredFlags []string
	Protocol       string
	TargetAddr     string
	eventCounts    map[string]int
	eventTotal     int
	writeTotal     int
	offHoursWrites int
}

func (c *ConnectionContext) RecordEvent(opType string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(opType) > 4096 {
		opType = opType[:4096]
	}
	if c.eventCounts == nil {
		c.eventCounts = make(map[string]int)
		for _, event := range c.Events {
			c.countEvent(event)
		}
	}
	event := EventRecord{OpType: opType, Timestamp: time.Now()}
	c.countEvent(event)
	// Keep recent evidence bounded; exact lifetime aggregate counters survive
	// eviction and are used for connection summaries.
	if len(c.Events) >= 4096 {
		copy(c.Events, c.Events[1:])
		c.Events = c.Events[:4095]
	}
	c.Events = append(c.Events, event)
}

func (c *ConnectionContext) countEvent(event EventRecord) {
	c.eventTotal++
	if !isReadOp(event.OpType) {
		c.writeTotal++
		if event.Timestamp.Hour() < 6 {
			c.offHoursWrites++
		}
	}
	key := event.OpType
	if _, exists := c.eventCounts[key]; !exists && len(c.eventCounts) >= 256 {
		if isReadOp(key) {
			key = "GET [other]"
		} else {
			key = "WRITE [other]"
		}
	}
	c.eventCounts[key]++
}

func (c *ConnectionContext) EventTotal() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.eventCounts != nil {
		return c.eventTotal
	}
	return len(c.Events)
}
func (c *ConnectionContext) OffHoursWriteTotal() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.eventCounts != nil {
		return c.offHoursWrites
	}
	result := 0
	for _, event := range c.Events {
		if event.Timestamp.Hour() < 6 && !isReadOp(event.OpType) {
			result++
		}
	}
	return result
}

// EventsSnapshot returns an immutable view of the events recorded so far.
// A connection may carry multiple concurrent streams, so callers must not
// iterate the exported compatibility field while RecordEvent is appending.
func (c *ConnectionContext) EventsSnapshot() []EventRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]EventRecord(nil), c.Events...)
}

// Snapshot freezes the connection facts and accumulated behavioral evidence
// for asynchronous analysis. The returned context owns its slices and mutex.
func (c *ConnectionContext) Snapshot() *ConnectionContext {
	c.mu.RLock()
	defer c.mu.RUnlock()
	counts := map[string]int(nil)
	if c.eventCounts != nil {
		counts = make(map[string]int, len(c.eventCounts))
		for key, count := range c.eventCounts {
			counts[key] = count
		}
	}
	return &ConnectionContext{
		ConnectionID: c.ConnectionID, UserID: c.UserID, DeviceUUID: c.DeviceUUID,
		ConnectedAt: c.ConnectedAt, IP: c.IP, OSType: c.OSType,
		EndedAt:        c.EndedAt,
		Events:         append([]EventRecord(nil), c.Events...),
		TriggeredFlags: append([]string(nil), c.TriggeredFlags...),
		Protocol:       c.Protocol, TargetAddr: c.TargetAddr,
		eventCounts: counts, eventTotal: c.eventTotal, writeTotal: c.writeTotal, offHoursWrites: c.offHoursWrites,
	}
}

// ObservationFacts copies identity and the latest event only. Asynchronous
// ingestion must not copy a growing connection history on every operation.
func (c *ConnectionContext) ObservationFacts() *ConnectionContext {
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := &ConnectionContext{ConnectionID: c.ConnectionID, UserID: c.UserID, DeviceUUID: c.DeviceUUID, ConnectedAt: c.ConnectedAt, IP: c.IP, OSType: c.OSType, Protocol: c.Protocol, TargetAddr: c.TargetAddr}
	if len(c.Events) > 0 {
		result.Events = append(result.Events, c.Events[len(c.Events)-1])
	}
	return result
}

// TriggeredFlagsSnapshot returns a copy suitable for summaries and auditing.
func (c *ConnectionContext) TriggeredFlagsSnapshot() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.TriggeredFlags...)
}

// RecordTriggeredFlag attaches a rule/anomaly identifier to the connection so
// the completed portrait can learn from decisions made during the session.
func (c *ConnectionContext) RecordTriggeredFlag(flag string) {
	if flag == "" || flag == "none" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, existing := range c.TriggeredFlags {
		if existing == flag {
			return
		}
	}
	c.TriggeredFlags = append(c.TriggeredFlags, flag)
}

func (c *ConnectionContext) EventCounts() map[string]int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	counts := make(map[string]int)
	if c.eventCounts != nil {
		for key, count := range c.eventCounts {
			counts[key] = count
		}
		return counts
	}
	for _, e := range c.Events {
		counts[e.OpType]++
	}
	return counts
}

func isReadOp(opType string) bool {
	normalized := strings.TrimSpace(opType)
	return strings.HasPrefix(normalized, "GET ") ||
		strings.HasPrefix(normalized, "HEAD ") ||
		strings.HasPrefix(normalized, "OPTIONS ")
}

func (c *ConnectionContext) WriteRatio() float64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.eventCounts != nil && c.eventTotal > 0 {
		return float64(c.writeTotal) / float64(c.eventTotal)
	}
	events := c.Events
	if len(events) == 0 {
		return 0.0
	}
	writeCount := 0
	for _, e := range events {
		if !isReadOp(e.OpType) {
			writeCount++
		}
	}
	return float64(writeCount) / float64(len(events))
}

type ConnectionSummary struct {
	Replayed       bool `json:"-"` // duplicate close delivery; must not train twice
	ConnectionID   string
	UserID         string
	DeviceUUID     string
	ConnectedAt    time.Time
	EndedAt        time.Time
	DurationSec    float64
	IP             string
	EventCounts    map[string]int
	FlagsTriggered []string
	OffHoursWrites int
	TotalEvents    int
	WriteRatio     float64
}

type PoolPolicy struct {
	MinWorkers             int
	MaxWorkers             int
	ScaleUpThreshold       int
	ScaleUpStep            int
	MaxQueueSize           int
	IdleTimeoutSec         int
	HealthCheckIntervalSec int
}

type ParsedRequest struct {
	ConnectionID string
	DeviceUUID   string
	UserID       string
	Timestamp    time.Time
	Method       string
	Path         string
	Headers      map[string]string
	Body         []byte
	Fingerprint  DeviceFingerprint
	OpKey        string
	TargetAddr   string `json:"target_addr,omitempty"` // 目标服务器地址，如 "example.com:80"
	// todo 最好TCP要拓展更多的语义，可以作为可选字段，由于增强决策引擎的功能，需要和决策引擎一起设计我认为会比较合理
}

func ParseProxyRequest(connectionID, deviceUUID, userID string, timestamp int64, rawHTTPRequest []byte) (*ParsedRequest, error) {
	req := &ParsedRequest{
		ConnectionID: connectionID, DeviceUUID: deviceUUID, UserID: userID,
		Timestamp: time.UnixMilli(timestamp), Headers: make(map[string]string),
	}
	if len(rawHTTPRequest) == 0 {
		return nil, fmt.Errorf("empty raw_http_request")
	}
	if err := req.parseHTTPRequest(rawHTTPRequest); err != nil {
		return nil, err
	}
	//req.extractFingerprint()
	req.OpKey = req.Method + " " + req.Path
	return req, nil
}
func (r *ParsedRequest) parseHTTPRequest(raw []byte) error {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	if !scanner.Scan() {
		return fmt.Errorf("missing request line")
	}
	parts := strings.SplitN(strings.TrimSpace(scanner.Text()), " ", 3)
	if len(parts) < 2 {
		return fmt.Errorf("invalid request line")
	}
	r.Method = strings.ToUpper(parts[0])
	r.Path = parts[1]
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			break
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		r.Headers[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
	}
	var body bytes.Buffer
	for scanner.Scan() {
		body.Write(scanner.Bytes())
		body.WriteByte(10)
	}
	r.Body = bytes.TrimRight(body.Bytes(), "\n")

	// 提取 Host 头作为目标地址
	if host, ok := r.Headers["Host"]; ok && host != "" {
		r.TargetAddr = host
		// 注意：如果 Host 不带端口，可根据请求的 Scheme 补充默认端口
		// 例如：如果 r.Method 不是 CONNECT，且没有端口，对于 http 默认 80，https 默认 443
		// 目前仅作提取，不加默认端口，保证后续可用
	}
	return scanner.Err()
}
func (r *ParsedRequest) extractFingerprint() {
	set := func(val string) *string {
		if val == "" {
			return nil
		}
		return &val
	}
	r.Fingerprint = DeviceFingerprint{
		UUID: set(r.Headers["X-Proxy-UUID"]), OS: set(r.Headers["X-Proxy-OS"]),
		IP: set(r.Headers["X-Proxy-IP"]), Port: set(r.Headers["X-Proxy-Port"]),
		Protocol: set(r.Headers["X-Proxy-Protocol"]), Reserved: set(r.Headers["X-Proxy-Reserved"]),
	}
}

type Task struct {
	Req       *ParsedRequest
	RiskLevel RiskLevel
	ResultCh  chan *Decision
}
