package grpc

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"Threshold/pkg/config"
	"Threshold/pkg/dynkey"
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/reload"
	"Threshold/pkg/types"
	"Threshold/pkg/waiter"
	"Threshold/server/admin"
	"Threshold/server/alert"
	"Threshold/server/controlplane"
	"Threshold/server/decision"
	"Threshold/server/dispatch"
	"Threshold/server/fingerprint"
	"Threshold/server/node"
	"Threshold/server/output"
	"Threshold/server/portrait"
	router_v1 "Threshold/server/router/router_v1"
	"Threshold/server/router/router_v2"
	"Threshold/server/security"
	"Threshold/server/security/upstream"
	"Threshold/server/token"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Handler struct {
	listenerLoad atomic.Pointer[func() *pb.ListenerLoad]
	pb.UnimplementedSecurityProxyServer

	mu          sync.RWMutex
	connections map[string]*types.ConnectionContext

	fpTree     *fingerprint.Tree
	engine     decision.Evaluator
	r          *router_v1.Router
	r2         *router_v2.Router
	outputBuf  *output.OutputBuffer
	alertQueue *alert.AlertQueue
	portrait   *portrait.Store
	analyzer   *decision.AsyncAnalyzer
	waiter     *waiter.Waiter
	notifySubs sync.Map
	dm         *dispatch.DispatchManager

	AdminStore *admin.Store
	TokenStore *token.Store

	runtime       security.Runtime
	executor      *security.OperationExecutor
	runtimeConfig *controlplane.RuntimeConfigManager
	cluster       *controlplane.Cluster
	controlNode   *node.Node
	dynamicKey    *dynkey.Manager
	cfgPath       string
	reloader      *reload.GlobalReloader
	connectionSeq atomic.Uint64
	requestSeq    atomic.Uint64
}

func NewHandler(
	fpTree *fingerprint.Tree,
	engine decision.Evaluator,
	r *router_v1.Router,
	r2 *router_v2.Router,
	outputBuf *output.OutputBuffer,
	alertQueue *alert.AlertQueue,
	portraitStore *portrait.Store,
	w *waiter.Waiter,
	dm *dispatch.DispatchManager,
	AdminStore *admin.Store,
	TokenStore *token.Store,
	rt security.Runtime,
	cfgPath string,
	reloader *reload.GlobalReloader,
) *Handler {
	//NewWaiter()
	return &Handler{
		connections: make(map[string]*types.ConnectionContext),
		fpTree:      fpTree,
		engine:      engine,
		r:           r,
		r2:          r2,
		outputBuf:   outputBuf,
		alertQueue:  alertQueue,
		portrait:    portraitStore,
		waiter:      w,
		dm:          dm,
		AdminStore:  AdminStore,
		TokenStore:  TokenStore,
		runtime:     rt,
		executor:    security.NewOperationExecutor(rt),
		cfgPath:     cfgPath,
		reloader:    reloader,
	}
}

// SetRuntimeConfigManager attaches the versioned control-plane resource after
// the Handler's legacy dependencies have been assembled.
func (h *Handler) SetRuntimeConfigManager(manager *controlplane.RuntimeConfigManager) {
	h.runtimeConfig = manager
}

// SetDynamicKeyManager enables application-layer client authentication for
// Mode1/Mode2. The gRPC TLS layer authenticates the server; this proof binds
// the client device and requested target without requiring a client certificate.
func (h *Handler) SetDynamicKeyManager(manager *dynkey.Manager) {
	h.dynamicKey = manager
}

func (h *Handler) SetPortraitAnalyzer(analyzer *decision.AsyncAnalyzer) {
	h.analyzer = analyzer
}

// ============================================================
// EstablishConnection
// ============================================================
func (h *Handler) EstablishConnection(ctx context.Context, req *pb.ConnectionInit) (*pb.ConnectionAck, error) {
	if h.cluster != nil {
		if err := h.cluster.Admit(ctx); err != nil {
			return &pb.ConnectionAck{Accepted: false, Reason: err.Error()}, nil
		}
	}
	log.Printf("EstablishConnection called")
	if req.UserId == "" || req.DeviceUuid == "" {
		return &pb.ConnectionAck{Accepted: false, Reason: "missing user_id or device_uuid"}, nil
	}
	if h.dynamicKey != nil {
		facts := dynkey.ConnectionFacts{
			UserID: req.UserId, DeviceUUID: req.DeviceUuid, IP: req.Ip,
			OSType: req.OsType, Timestamp: req.Timestamp,
			Protocol: req.Protocol, TargetAddr: req.TargetAddr,
		}
		if req.AuthMode != dynkey.ConnectionAuthMode || req.AuthVersion != dynkey.ConnectionAuthVersion ||
			!h.dynamicKey.VerifyConnection(facts, req.AuthNonce, req.AuthToken) {
			log.Printf("[AUTH] dynamic-key rejection: device=%q target=%q", req.DeviceUuid, req.TargetAddr)
			return &pb.ConnectionAck{Accepted: false, Reason: "dynamic key authentication failed"}, nil
		}
	}
	if h.portrait != nil && h.portrait.IsBlacklisted(req.DeviceUuid) {
		return &pb.ConnectionAck{Accepted: false, Reason: "device is administratively blacklisted"}, nil
	}
	if posture, blocked := h.analyzer.Blocked(req.UserId, req.DeviceUuid); blocked {
		return &pb.ConnectionAck{Accepted: false, Reason: "portrait posture blocked: " + posture.Reason}, nil
	}
	protocol := req.Protocol
	if protocol == "" {
		protocol = "http"
	}
	connIP := req.Ip
	fp := types.DeviceFingerprint{OS: &req.OsType, IP: &connIP, UUID: &req.DeviceUuid}
	log.Println(fp)
	result := h.fpTree.Match(fp)

	if !result.Matched {
		if result.Blocked {
			log.Println("[Blocked] device not registered!")
			return &pb.ConnectionAck{Accepted: false, Reason: "device was blocked"}, nil
		}
		return &pb.ConnectionAck{Accepted: false, Reason: "device was not registered"}, nil
	}
	if len(result.AuditDiffs) > 0 {
		for _, d := range result.AuditDiffs {
			log.Printf("[AUDIT] UUID=%s %s drift: %s → %s (path=%s)",
				string(*fp.UUID), d.Dimension,
				d.Registered, d.Actual, result.MatchPath)
		}
	}

	log.Printf("[UnBlocked] device registered: %s", connIP)
	devicePrefix := req.DeviceUuid
	if len(devicePrefix) > 8 {
		devicePrefix = devicePrefix[:8]
	}
	connID := fmt.Sprintf("conn-%s-%d-%d", devicePrefix, time.Now().UnixMilli(), h.connectionSeq.Add(1))
	connCtx := &types.ConnectionContext{
		ConnectionID: connID, UserID: req.UserId, DeviceUUID: req.DeviceUuid,
		ConnectedAt: time.UnixMilli(req.Timestamp), IP: req.Ip, OSType: req.OsType, Protocol: protocol, TargetAddr: req.TargetAddr,
	}
	log.Printf("[ESTABLISH] targetAddr:%s", req.TargetAddr)
	h.mu.Lock()
	h.connections[connID] = connCtx
	h.mu.Unlock()

	return &pb.ConnectionAck{ConnectionId: connID, Accepted: true}, nil
}

// ============================================================
// ProxyStream
// ============================================================
func (h *Handler) ProxyStream(stream pb.SecurityProxy_ProxyStreamServer) error {
	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}

		// 获取连接上下文
		h.mu.RLock()
		connCtx, exists := h.connections[req.ConnectionId]
		h.mu.RUnlock()
		if !exists {
			stream.Send(&pb.ProxyResponse{
				ConnectionId: req.ConnectionId,
				Status:       pb.Status_BLOCKED,
				Reason:       "unknown connection",
			})
			continue
		}
		if h.portrait != nil && h.portrait.IsBlacklisted(connCtx.DeviceUUID) {
			_ = stream.Send(&pb.ProxyResponse{ConnectionId: req.ConnectionId, Status: pb.Status_BLOCKED, Reason: "device is administratively blacklisted"})
			continue
		}
		if posture, blocked := h.analyzer.Blocked(connCtx.UserID, connCtx.DeviceUUID); blocked {
			_ = stream.Send(&pb.ProxyResponse{ConnectionId: req.ConnectionId, Status: pb.Status_BLOCKED, Reason: "portrait posture blocked: " + posture.Reason})
			continue
		}
		// A ProxyStream frame belongs to the authenticated connection context.
		// Per-frame identity is compatibility metadata only and must never switch
		// the device or user after EstablishConnection has admitted the session.
		if (req.DeviceUuid != "" && req.DeviceUuid != connCtx.DeviceUUID) ||
			(req.UserId != "" && req.UserId != connCtx.UserID) {
			_ = stream.Send(&pb.ProxyResponse{
				ConnectionId: req.ConnectionId,
				Status:       pb.Status_BLOCKED,
				Reason:       "stream identity does not match authenticated connection",
			})
			continue
		}
		req.DeviceUuid = connCtx.DeviceUUID
		req.UserId = connCtx.UserID

		// ----- 1. 解析请求 -----
		var parsed *types.ParsedRequest
		if connCtx.Protocol == "http" {
			parsed, err = types.ParseProxyRequest(req.ConnectionId, req.DeviceUuid, req.UserId, req.Timestamp, req.RawHttpRequest)
			if err != nil {
				log.Printf("parse HTTP request: %v", err)
				stream.Send(&pb.ProxyResponse{
					ConnectionId: req.ConnectionId,
					Status:       pb.Status_BLOCKED,
					Reason:       "parse error",
				})
				continue
			}
			if connCtx.TargetAddr != "" {
				parsed.TargetAddr = connCtx.TargetAddr
			}
			// Legacy HTTP forwarding also receives authoritative identity headers;
			// client-supplied values cannot impersonate another admitted device.
			parsed.Headers["X-Proxy-UUID"] = connCtx.DeviceUUID
			parsed.Headers["X-Proxy-IP"] = connCtx.IP
			parsed.Headers["X-Proxy-OS"] = connCtx.OSType
		} else {
			parsed = &types.ParsedRequest{
				ConnectionID: req.ConnectionId,
				DeviceUUID:   req.DeviceUuid,
				UserID:       req.UserId,
				Timestamp:    time.UnixMilli(req.Timestamp),
				Method:       "TCP",
				Path:         connCtx.TargetAddr,
				OpKey:        "TCP " + connCtx.TargetAddr,
				Body:         req.RawHttpRequest,
				Headers:      make(map[string]string),
				TargetAddr:   connCtx.TargetAddr,
			}
		}

		// 记录事件
		if connCtx != nil {
			connCtx.RecordEvent(parsed.OpKey)
		}

		// ----- 2. 路由 -----
		var riskLevel types.RiskLevel
		if connCtx.Protocol == "http" {
			if h.r == nil {
				log.Println("[Server] router_v1 not enabled")
				continue
			}
			riskLevel = h.r.Classify(parsed)
		} else {
			if h.r2 == nil {
				log.Println("[Server] router_v2 not enabled")
				continue
			}
			riskLevel = h.r2.Classify(parsed)
		}
		if connCtx.Protocol == "http" {
			h.analyzer.ObserveOperation(connCtx, parsed, riskLevel)
		}

		// Runtime-enabled Mode2 shares the same effectful business path as the
		// Mode3 framed listener. The legacy risk pipeline remains a pre-effect
		// admission step, but must not also publish to OutputBuffer's Sender.
		if h.runtime != nil {
			decisionResult := &types.Decision{Action: types.ALLOW, Reason: "L0 direct pass", RuleID: "L0"}
			if decisionResult == nil {
				_ = stream.Send(&pb.ProxyResponse{
					ConnectionId: parsed.ConnectionID,
					Status:       pb.Status_RATE_LIMITED,
					Reason:       "dispatch failed",
				})
				continue
			}
			if decisionResult.Action == types.THROTTLE {
				_ = stream.Send(&pb.ProxyResponse{
					ConnectionId: parsed.ConnectionID,
					Status:       pb.Status_RATE_LIMITED,
					Reason:       decisionResult.Reason,
				})
				continue
			}
			if !isEffectAllowedDecision(decisionResult) {
				_ = stream.Send(&pb.ProxyResponse{
					ConnectionId: parsed.ConnectionID,
					Status:       pb.Status_BLOCKED,
					Reason:       decisionResult.Reason,
				})
				continue
			}

			result := h.executor.Execute(&security.ForwardRequest{
				ConnID:     req.ConnectionId,
				DeviceUUID: req.DeviceUuid,
				Target:     connCtx.TargetAddr,
				RawPayload: req.RawHttpRequest,
			})
			switch result.Status {
			case security.OperationOK:
				// Preserve PullApproved observability without scheduling a second
				// backend request through the legacy Sender.
				if h.outputBuf != nil {
					h.outputBuf.Record(output.Message{Request: parsed, Decision: decisionResult})
				}
				_ = stream.Send(&pb.ProxyResponse{
					ConnectionId:    req.ConnectionId,
					Status:          pb.Status_OK,
					RawHttpResponse: result.Payload,
				})
			case security.OperationDenied:
				_ = stream.Send(&pb.ProxyResponse{
					ConnectionId: req.ConnectionId,
					Status:       pb.Status_BLOCKED,
					Reason:       result.Err.Error(),
				})
			default:
				_ = stream.Send(&pb.ProxyResponse{
					ConnectionId: req.ConnectionId,
					Status:       pb.Status_RATE_LIMITED,
					Reason:       result.Err.Error(),
				})
			}
			continue
		}

		// ----- 3. 生成请求 ID 并注册 Waiter（legacy no-Runtime path） -----
		reqID := fmt.Sprintf("%s-%d", req.ConnectionId, h.requestSeq.Add(1))
		respCh := h.waiter.Register(reqID)
		defer h.waiter.Unregister(reqID)

		var decisionResult *types.Decision

		// ----- 4. 决策与分发 -----
		if h.dm == nil && riskLevel == types.L0 {
			// L0 直传，不入队
			decisionResult = &types.Decision{
				Action: types.ALLOW,
				Reason: "L0 direct pass",
				RuleID: "L0",
			}
			// L0 直接放入 OutputBuffer，携带 RequestID 以便 Sender 通过 Waiter 回传响应
			h.outputBuf.Put(output.Message{
				Request:   parsed,
				Decision:  decisionResult,
				RequestID: reqID,
			})
		} else if h.dm != nil {
			// L1-L3 交给 DispatchManager 异步处理（内部决策 + 放入 OutputBuffer/AlertQueue）
			// 注意：Enqueue 会阻塞等待 Worker 决策完成并返回 decisionResult
			// Worker 会将消息（含 RequestID）放入 OutputBuffer，最终由 Sender 通过 Waiter 回传响应
			decisionResult = h.dm.EnqueueContext(parsed, riskLevel, reqID, connCtx, nil)
			if decisionResult == nil {
				stream.Send(&pb.ProxyResponse{
					ConnectionId: parsed.ConnectionID,
					Status:       pb.Status_RATE_LIMITED,
					Reason:       "dispatch failed",
				})
				continue
			}
			// Worker 已经将消息放入 OutputBuffer/AlertQueue，这里不需要再放
		} else {
			decisionResult = &types.Decision{Action: types.THROTTLE, Reason: "dispatch unavailable", RuleID: "DISPATCH_UNAVAILABLE"}
		}

		// ----- 5. 阻断处理（不需要等待后端响应） -----
		if isBlockingDecision(decisionResult) {
			stream.Send(&pb.ProxyResponse{
				ConnectionId: parsed.ConnectionID,
				Status:       pb.Status_BLOCKED,
				Reason:       decisionResult.Reason,
			})
			continue
		}

		// ----- 6. 放行：等待后端响应（通过 Waiter） -----
		select {
		case respData := <-respCh:
			// 正常收到后端响应
			if respData.Error != nil {
				stream.Send(&pb.ProxyResponse{
					ConnectionId: parsed.ConnectionID,
					Status:       pb.Status_BLOCKED,
					Reason:       respData.Error.Error(),
				})
			} else {
				stream.Send(&pb.ProxyResponse{
					ConnectionId:    parsed.ConnectionID,
					Status:          respData.Status,
					Reason:          respData.Reason,
					RawHttpResponse: respData.Body, // 真实的业务响应数据
				})
			}
		case <-time.After(h.waiter.Timeout()):
			// 超时：移除等待，返回限流响应
			h.waiter.Unregister(reqID)
			stream.Send(&pb.ProxyResponse{
				ConnectionId: parsed.ConnectionID,
				Status:       pb.Status_RATE_LIMITED,
				Reason:       "backend response timeout",
			})
		}
	}
}

func isBlockingDecision(decision *types.Decision) bool {
	if decision == nil {
		return false
	}
	return !decision.Action.AllowsEffect()
}

func isEffectAllowedDecision(decision *types.Decision) bool {
	if decision == nil {
		return false
	}
	return decision.Action.AllowsEffect()
}

// ============================================================
// CloseConnection
// ============================================================
func (h *Handler) CloseConnection(ctx context.Context, req *pb.ConnectionClose) (*pb.CloseAck, error) {
	h.mu.Lock()
	connCtx, exists := h.connections[req.ConnectionId]
	if exists {
		delete(h.connections, req.ConnectionId)
	}
	h.mu.Unlock()

	if !exists {
		return &pb.CloseAck{Success: false}, nil
	}

	// Portrait is optional in the deployment configuration. Closing a valid
	// Mode1/Mode2 connection must not turn into an internal RPC failure merely
	// because the optional portrait store is disabled.
	if h.portrait != nil {
		if h.analyzer != nil {
			h.analyzer.ObserveConnectionClosed(connCtx)
		} else if summary, err := h.portrait.RecordConnection(connCtx); err != nil {
			log.Printf("[PORTRAIT] failed to update on close: %v", err)
		} else if observer, ok := h.engine.(decision.ConnectionObserver); ok {
			observer.ObserveConnection(summary)
		}
	}

	return &pb.CloseAck{Success: true}, nil
}

// ============================================================
// PullApproved
// ============================================================
func (h *Handler) PullApproved(stream pb.SecurityProxy_PullApprovedServer) error {
	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}

		batchSize := int(req.BatchSize)
		if batchSize <= 0 {
			batchSize = 100
		}

		allMsgs := h.outputBuf.Pull()
		count := batchSize
		if count > len(allMsgs) {
			count = len(allMsgs)
		}

		for i := 0; i < count; i++ {
			msg := allMsgs[i]
			approved := &pb.ApprovedMessage{
				MessageId:      fmt.Sprintf("%s-%d", msg.Request.ConnectionID, i),
				ConnectionId:   msg.Request.ConnectionID,
				RawHttpRequest: msg.Request.Body,
				DecisionAction: msg.Decision.Action.String(),
				DecisionReason: msg.Decision.Reason,
				Timestamp:      time.Now().UnixMilli(),
			}
			if err := stream.Send(approved); err != nil {
				return err
			}
		}

		if count < len(allMsgs) {
			for i := count; i < len(allMsgs); i++ {
				h.outputBuf.Put(allMsgs[i])
			}
		}
	}
}

// ============================================================
// SubscribeNotify
// ============================================================
func (h *Handler) SubscribeNotify(req *pb.NotifyRequest, stream pb.SecurityProxy_SubscribeNotifyServer) error {
	if req.SubscriberId == "" {
		return status.Errorf(codes.InvalidArgument, "missing subscriber_id")
	}

	ch := h.alertQueue.Subscribe(req.SubscriberId)
	defer h.alertQueue.Unsubscribe(req.SubscriberId)

	for {
		select {
		case entry, ok := <-ch:
			if !ok {
				return nil
			}
			event := &pb.NotifyEvent{
				EventId:      fmt.Sprintf("alert-%d", time.Now().UnixNano()),
				EventType:    pb.EventType_ALERT_TRIGGERED,
				UserId:       entry.Request.UserID,
				ConnectionId: entry.Request.ConnectionID,
				DeviceUuid:   entry.Request.DeviceUUID,
				Message:      entry.Decision.Reason,
				Timestamp:    time.Now().UnixMilli(),
			}
			if err := stream.Send(event); err != nil {
				return err
			}
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

// ============================================================
// BroadcastNotify
// ============================================================
func (h *Handler) BroadcastNotify(event *pb.NotifyEvent) {
	h.notifySubs.Range(func(key, value interface{}) bool {
		ch := value.(chan *pb.NotifyEvent)
		select {
		case ch <- event:
		default:
		}
		return true
	})
}

// ============================================================
// Admin: 初始化管理员（仅首次可用）
// TODO(cheng) 为了安全起见我们暂时只设置一个管理员，并且只能被调用一次，
// ============================================================
func (h *Handler) InitAdmin(ctx context.Context, req *pb.InitAdminRequest) (*pb.InitAdminResponse, error) {
	if h.cluster != nil {
		if err := h.cluster.Sync(ctx); err != nil {
			return &pb.InitAdminResponse{Reason: err.Error()}, nil
		}
		if h.AdminStore.HasAdmin() {
			return &pb.InitAdminResponse{Reason: "admin already initialized"}, nil
		}
		if req.Username == "" || req.Password == "" {
			return &pb.InitAdminResponse{Reason: "username/password required"}, nil
		}
		status, err := h.cluster.Group.Status()
		if err != nil || status.ID != status.Lead {
			return &pb.InitAdminResponse{Reason: "initialize administrator on current leader"}, nil
		}
		stored, err := os.ReadFile("./data/admin_passcode.txt")
		if err != nil || string(stored) != req.Passcode {
			return &pb.InitAdminResponse{Reason: "invalid passcode"}, nil
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(admin.Credential{Username: req.Username, Hash: hash, CreatedAt: time.Now().UTC().Format(time.RFC3339)})
		if err != nil {
			return nil, err
		}
		if err := h.cluster.Mutate(ctx, "admin", "primary", 0, raw, false); err != nil {
			return &pb.InitAdminResponse{Reason: err.Error()}, nil
		}
		os.Remove("./data/admin_passcode.txt")
		return &pb.InitAdminResponse{Success: true}, nil
	}
	if h.AdminStore == nil {
		return &pb.InitAdminResponse{Success: false, Reason: "admin store not initialized"}, nil
	}

	if h.AdminStore.HasAdmin() {
		return &pb.InitAdminResponse{Success: false, Reason: "admin already initialized"}, nil
	}

	if req.Username == "" || req.Password == "" {
		return &pb.InitAdminResponse{Success: false, Reason: "username and password are required"}, nil
	}

	// 验证一次性口令
	if err := admin.ValidatePasscode("./data", req.Passcode); err != nil {
		log.Printf("[ADMIN] init failed: invalid passcode")
		return &pb.InitAdminResponse{Success: false, Reason: "invalid passcode"}, nil
	}

	if err := h.AdminStore.InitAdmin(req.Username, req.Password); err != nil {
		return &pb.InitAdminResponse{Success: false, Reason: err.Error()}, nil
	}

	log.Printf("[ADMIN] admin initialized: user=%s", req.Username)
	return &pb.InitAdminResponse{Success: true}, nil
}

// ============================================================
// Admin: 登录获取 Token
// ============================================================

func (h *Handler) LoginAdmin(ctx context.Context, req *pb.LoginAdminRequest) (*pb.LoginAdminResponse, error) {
	if h.cluster != nil {
		if err := h.cluster.Sync(ctx); err != nil {
			return &pb.LoginAdminResponse{Reason: err.Error()}, nil
		}
	}
	if h.AdminStore == nil || h.TokenStore == nil {
		return &pb.LoginAdminResponse{Success: false, Reason: "admin/token store not initialized"}, nil
	}

	// 验证密码
	if err := h.AdminStore.Verify(req.Username, req.Password); err != nil {
		log.Printf("[ADMIN] login failed: user=%s err=%v", req.Username, err)
		return &pb.LoginAdminResponse{Success: false, Reason: "invalid credentials"}, nil
	}

	// TTL: 客户端请求 vs 服务端上限
	maxTTL := 7 * 24 * time.Hour // 7 天上限
	requestedTTL := time.Duration(req.TtlSeconds) * time.Second
	if requestedTTL <= 0 || requestedTTL > maxTTL {
		requestedTTL = 24 * time.Hour
	}

	var tokenStr string
	var expiresAt int64
	var err error
	if h.cluster != nil {
		now := time.Now()
		entry := token.Entry{Token: uuid.NewString(), Username: req.Username, CreatedAt: now.UnixMilli(), ExpiresAt: now.Add(requestedTTL).UnixMilli()}
		raw, marshalErr := json.Marshal(entry)
		err = marshalErr
		if err == nil {
			err = h.cluster.Mutate(ctx, "admin_token", entry.Token, 0, raw, false)
		}
		tokenStr = entry.Token
		expiresAt = entry.ExpiresAt
	} else {
		tokenStr, expiresAt, err = h.TokenStore.Generate(req.Username, requestedTTL)
	}
	if err != nil {
		return &pb.LoginAdminResponse{Success: false, Reason: fmt.Sprintf("token generation failed: %v", err)}, nil
	}

	log.Printf("[ADMIN] login success: user=%s ttl=%v", req.Username, requestedTTL)
	return &pb.LoginAdminResponse{
		Success:   true,
		Token:     tokenStr,
		ExpiresAt: expiresAt,
	}, nil
}

func (h *Handler) validateAdminToken(tokenStr string) error {
	if h.cluster != nil {
		if err := h.cluster.Gate(""); err != nil {
			return err
		}
	}
	if h.TokenStore == nil {
		return fmt.Errorf("token store not initialized")
	}
	if tokenStr == "" {
		return fmt.Errorf("token is required")
	}
	if h.cluster != nil {
		// A leftover replica-local token must never become an administrator
		// credential merely because its local AEAD key can decrypt it.
		fact, err := h.cluster.Group.LocalResource("admin_token", tokenStr)
		if err != nil {
			return err
		}
		if fact.Version == 0 || fact.Deleted {
			return fmt.Errorf("admin token is not committed in this cluster")
		}
	}
	_, err := h.TokenStore.Validate(tokenStr)
	if err != nil {
		return fmt.Errorf("token validation failed: %w", err)
	}
	return nil
}

// ============================================================
// Admin: Device management
// ============================================================

func (h *Handler) RegisterDevice(ctx context.Context, req *pb.RegisterDeviceRequest) (*pb.RegisterDeviceResponse, error) {
	// Token 校验
	if err := h.validateAdminToken(req.Token); err != nil {
		return &pb.RegisterDeviceResponse{Success: false, Reason: err.Error()}, nil
	}

	osType := req.OsType
	ip := req.Ip
	fp := types.DeviceFingerprint{UUID: &req.DeviceUuid, OS: &osType, IP: &ip}
	if h.cluster != nil {
		if req.DeviceUuid == "" {
			return &pb.RegisterDeviceResponse{Reason: "UUID required"}, nil
		}
		version, err := h.cluster.Version("fingerprint", req.DeviceUuid)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(fp)
		if err != nil {
			return nil, err
		}
		if err := h.cluster.Mutate(ctx, "fingerprint", req.DeviceUuid, version, raw, false); err != nil {
			return &pb.RegisterDeviceResponse{Reason: err.Error()}, nil
		}
		return &pb.RegisterDeviceResponse{Success: true}, nil
	}
	if err := h.fpTree.Register("admin", fp); err != nil {
		return &pb.RegisterDeviceResponse{Success: false, Reason: err.Error()}, nil
	}
	log.Printf("[ADMIN] device registered: uuid=%s os=%s ip=%s", req.DeviceUuid, req.OsType, req.Ip)
	return &pb.RegisterDeviceResponse{Success: true}, nil
}

func (h *Handler) UnregisterDevice(ctx context.Context, req *pb.UnregisterDeviceRequest) (*pb.UnregisterDeviceResponse, error) {
	// Token 校验
	if err := h.validateAdminToken(req.Token); err != nil {
		return &pb.UnregisterDeviceResponse{Success: false, Reason: err.Error()}, nil
	}

	osType := req.OsType
	ip := req.Ip
	fp := types.DeviceFingerprint{UUID: &req.DeviceUuid, OS: &osType, IP: &ip}
	if h.cluster != nil {
		if req.DeviceUuid == "" {
			return &pb.UnregisterDeviceResponse{Reason: "UUID required"}, nil
		}
		version, err := h.cluster.Version("fingerprint", req.DeviceUuid)
		if err != nil {
			return nil, err
		}
		if err := h.cluster.Mutate(ctx, "fingerprint", req.DeviceUuid, version, nil, true); err != nil {
			return &pb.UnregisterDeviceResponse{Reason: err.Error()}, nil
		}
		return &pb.UnregisterDeviceResponse{Success: true}, nil
	}
	if err := h.fpTree.Unregister("admin", fp); err != nil {
		return &pb.UnregisterDeviceResponse{Success: false, Reason: err.Error()}, nil
	}
	log.Printf("[ADMIN] device unregistered: uuid=%s", req.DeviceUuid)
	return &pb.UnregisterDeviceResponse{Success: true}, nil
}

func (h *Handler) ListDevices(ctx context.Context, req *pb.ListDevicesRequest) (*pb.ListDevicesResponse, error) {
	// Token 校验
	if err := h.validateAdminToken(req.Token); err != nil {
		return nil, fmt.Errorf("auth failed: %w", err)
	}
	// 遍历指纹树获取已注册设备
	devices := h.fpTree.ListDevices(int(req.GetLimit()))
	log.Printf("[ADMIN] list devices: count=%d limit=%d", len(devices), req.GetLimit())
	return &pb.ListDevicesResponse{Devices: devices}, nil
}

// ===========================================================
// ============================================================
// ReloadSecurityRuntime: 动态重载安全运行时配置
// ============================================================
func (h *Handler) ReloadSecurityRuntime(ctx context.Context, req *pb.ReloadSecurityRuntimeRequest) (*pb.ReloadSecurityRuntimeResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: err.Error()}, nil
	}
	if h.runtime == nil {
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: "security runtime not enabled"}, nil
	}
	if h.runtimeConfig == nil {
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: "runtime control plane not initialized"}, nil
	}

	raw := req.GetConfigYaml()
	source := "submitted content"
	if len(raw) == 0 {
		cfgPath := req.GetConfigPath()
		if cfgPath == "" {
			cfgPath = h.cfgPath
		}
		if cfgPath == "" {
			return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: "config_yaml or config_path is required"}, nil
		}
		var err error
		raw, err = os.ReadFile(cfgPath)
		if err != nil {
			return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: fmt.Sprintf("read config: %v", err)}, nil
		}
		source = cfgPath
	}

	snapshot, err := h.runtimeConfig.Apply(ctx, req.GetExpectedVersion(), raw)
	if err != nil {
		log.Printf("[control_plane] runtime config rejected: source=%s expected_version=%d err=%v", source, req.GetExpectedVersion(), err)
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: err.Error()}, nil
	}
	log.Printf("[control_plane] runtime config applied: source=%s version=%d sha256=%s", source, snapshot.Version, snapshot.SHA256)
	return &pb.ReloadSecurityRuntimeResponse{
		Success: true, ReloadedAt: snapshot.AppliedAt, Version: snapshot.Version, ConfigSha256: snapshot.SHA256,
	}, nil
}

// GetSecurityRuntimeStatus 返回可安全用于管理面的运行时快照。该接口不返回
// manifest 内容、请求数据、污点状态或策略正文。
func (h *Handler) GetSecurityRuntimeStatus(ctx context.Context, req *pb.GetSecurityRuntimeStatusRequest) (*pb.GetSecurityRuntimeStatusResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.GetSecurityRuntimeStatusResponse{Enabled: false, Reason: err.Error()}, nil
	}
	if h.runtime == nil {
		return &pb.GetSecurityRuntimeStatusResponse{Enabled: false, Reason: "security runtime not enabled"}, nil
	}
	response := &pb.GetSecurityRuntimeStatusResponse{Enabled: true}
	if h.runtimeConfig != nil {
		snapshot := h.runtimeConfig.Snapshot()
		response.ConfigVersion = snapshot.Version
		response.ConfigSha256 = snapshot.SHA256
		response.ConfigAppliedAt = snapshot.AppliedAt
	}
	if aware, ok := h.runtime.(security.SidecarAware); ok {
		for _, item := range aware.Sidecars() {
			response.Sidecars = append(response.Sidecars, &pb.RuntimeSidecarStatus{
				Name: item.Name, Type: item.Type, Endpoint: item.Endpoint, Stage: string(item.Stage),
				Enabled: item.Enabled, FailClosed: item.FailClosed, TimeoutMs: int32(item.TimeoutMS),
			})
		}
	}
	if aware, ok := h.runtime.(security.RuntimePluginAware); ok {
		for _, item := range aware.RuntimePlugins() {
			response.RuntimePlugins = append(response.RuntimePlugins, &pb.ExternalRuntimePluginStatus{
				Name: item.Name, Kind: item.Kind, Endpoint: item.Endpoint, Generation: item.Generation,
				ConfigSha256: item.ConfigSHA256, CommitMode: string(item.CommitMode), ScopeAppId: item.ScopeAppID,
				ScopePathPrefix: item.ScopePathPrefix, Ready: item.Ready, Sidecar: item.Sidecar,
			})
		}
	}
	return response, nil
}

// GetApp returns one application routing resource from the currently applied
// Runtime generation.
func (h *Handler) GetApp(ctx context.Context, req *pb.GetAppRequest) (*pb.GetAppResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.GetAppResponse{Reason: err.Error()}, nil
	}
	if h.runtimeConfig == nil {
		return &pb.GetAppResponse{Reason: "runtime control plane not initialized"}, nil
	}
	app, snapshot, found, err := h.runtimeConfig.GetApp(req.GetId())
	if err != nil {
		return &pb.GetAppResponse{Reason: err.Error()}, nil
	}
	response := &pb.GetAppResponse{Found: found, Version: snapshot.Version}
	if found {
		response.App = appToProto(app)
	} else {
		response.Reason = fmt.Sprintf("app %q not found", req.GetId())
	}
	return response, nil
}

// ListApps returns a stable snapshot from one Runtime generation.
func (h *Handler) ListApps(ctx context.Context, req *pb.ListAppsRequest) (*pb.ListAppsResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.ListAppsResponse{Reason: err.Error()}, nil
	}
	if h.runtimeConfig == nil {
		return &pb.ListAppsResponse{Reason: "runtime control plane not initialized"}, nil
	}
	apps, snapshot, err := h.runtimeConfig.ListApps()
	if err != nil {
		return &pb.ListAppsResponse{Reason: err.Error()}, nil
	}
	response := &pb.ListAppsResponse{Version: snapshot.Version, Apps: make([]*pb.AppResource, 0, len(apps))}
	for _, app := range apps {
		response.Apps = append(response.Apps, appToProto(app))
	}
	return response, nil
}

func (h *Handler) UpsertApp(ctx context.Context, req *pb.UpsertAppRequest) (*pb.AppMutationResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.AppMutationResponse{Reason: err.Error()}, nil
	}
	if h.runtimeConfig == nil {
		return &pb.AppMutationResponse{Reason: "runtime control plane not initialized"}, nil
	}
	if req.GetApp() == nil {
		return &pb.AppMutationResponse{Reason: "app is required"}, nil
	}
	snapshot, err := h.runtimeConfig.UpsertApp(ctx, req.GetExpectedVersion(), appFromProto(req.GetApp()))
	if err != nil {
		return &pb.AppMutationResponse{Reason: err.Error()}, nil
	}
	log.Printf("[control_plane] app upserted: id=%s version=%d", req.GetApp().GetId(), snapshot.Version)
	return appMutationResponse(snapshot), nil
}

func (h *Handler) DeleteApp(ctx context.Context, req *pb.DeleteAppRequest) (*pb.AppMutationResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.AppMutationResponse{Reason: err.Error()}, nil
	}
	if h.runtimeConfig == nil {
		return &pb.AppMutationResponse{Reason: "runtime control plane not initialized"}, nil
	}
	snapshot, err := h.runtimeConfig.DeleteApp(ctx, req.GetExpectedVersion(), req.GetId())
	if err != nil {
		return &pb.AppMutationResponse{Reason: err.Error()}, nil
	}
	log.Printf("[control_plane] app deleted: id=%s version=%d", req.GetId(), snapshot.Version)
	return appMutationResponse(snapshot), nil
}

func (h *Handler) IssueCrossAppToken(ctx context.Context, req *pb.IssueCrossAppTokenRequest) (*pb.IssueCrossAppTokenResponse, error) {
	if err := h.validateAdminToken(req.GetToken()); err != nil {
		return &pb.IssueCrossAppTokenResponse{Reason: err.Error()}, nil
	}
	if h.runtimeConfig == nil {
		return &pb.IssueCrossAppTokenResponse{Reason: "runtime control plane not initialized"}, nil
	}
	issued, err := h.runtimeConfig.IssueCrossAppToken(req.GetFromApp(), req.GetToApp(), req.GetPath(), req.GetMethod(), time.Now())
	if err != nil {
		return &pb.IssueCrossAppTokenResponse{Reason: err.Error()}, nil
	}
	log.Printf("[control_plane] cross-app token issued: from=%s to=%s method=%s path=%s config_version=%d expires_at=%d",
		req.GetFromApp(), req.GetToApp(), req.GetMethod(), req.GetPath(), issued.Version, issued.ExpiresAt)
	return &pb.IssueCrossAppTokenResponse{
		Success: true, CrossAppToken: issued.Value, ExpiresAt: issued.ExpiresAt, ConfigVersion: issued.Version,
	}, nil
}

func appMutationResponse(snapshot controlplane.RuntimeConfigSnapshot) *pb.AppMutationResponse {
	return &pb.AppMutationResponse{Success: true, Version: snapshot.Version, ConfigSha256: snapshot.SHA256, AppliedAt: snapshot.AppliedAt}
}

func appToProto(app upstream.AppConfig) *pb.AppResource {
	result := &pb.AppResource{
		Id: app.ID, Domains: append([]string(nil), app.Domains...), Paths: append([]string(nil), app.Paths...),
		Backends: append([]string(nil), app.Backends...), Subnet: app.Subnet, LbPolicy: app.LBPolicy,
	}
	if app.Pool != nil {
		result.Pool = &pb.AppPoolConfig{
			LocalAddr: app.Pool.LocalAddr, MaxPerHost: int32(app.Pool.MaxPerHost), MinIdle: int32(app.Pool.MinIdle),
			MaxLifetime: app.Pool.MaxLifetime, MaxIdle: app.Pool.MaxIdle, CleanupMode: app.Pool.CleanupMode,
		}
	}
	return result
}

func appFromProto(app *pb.AppResource) upstream.AppConfig {
	result := upstream.AppConfig{
		ID: app.GetId(), Domains: append([]string(nil), app.GetDomains()...), Paths: append([]string(nil), app.GetPaths()...),
		Backends: append([]string(nil), app.GetBackends()...), Subnet: app.GetSubnet(), LBPolicy: app.GetLbPolicy(),
	}
	if app.GetPool() != nil {
		pool := app.GetPool()
		result.Pool = &upstream.AppPoolConfig{
			AppID: result.ID, LocalAddr: pool.GetLocalAddr(), MaxPerHost: int(pool.GetMaxPerHost()), MinIdle: int(pool.GetMinIdle()),
			MaxLifetime: pool.GetMaxLifetime(), MaxIdle: pool.GetMaxIdle(), CleanupMode: pool.GetCleanupMode(),
		}
	}
	return result
}

func logReloadConfig(cfgPath string, sr *config.SecurityRuntimeConfig) {
	log.Printf("[RELOAD] ===== security runtime reloaded from %s =====", cfgPath)
	log.Printf("[RELOAD]   Upstream Apps: %d", len(sr.Upstream.Apps))
	for _, app := range sr.Upstream.Apps {
		log.Printf("[RELOAD]     - %s: domains=%v paths=%v backends=%v subnet=%s",
			app.ID, app.Domains, app.Paths, app.Backends, app.Subnet)
	}
	log.Printf("[RELOAD]   Cross-App Policy: %s, Whitelist: %d rules",
		sr.CrossApp.DefaultPolicy, len(sr.CrossApp.Whitelist))
	for _, r := range sr.CrossApp.Whitelist {
		log.Printf("[RELOAD]     - %s -> %s  %s %s", r.From, r.To, r.Method, strings.Join(r.Paths, ","))
	}
	log.Printf("[RELOAD]   Field Filters: %d apps", len(sr.FieldFilter))
	log.Printf("[RELOAD]   Runtime Plugins: enabled=%t fail_closed=%t configured=%d",
		sr.RuntimePlugins.Enabled, sr.RuntimePlugins.FailClosed, len(sr.RuntimePlugins.Plugins))
	for _, plugin := range sr.RuntimePlugins.Plugins {
		log.Printf("[RELOAD]     - %s: sidecar=%s kind=%s enabled=%t generation=%s app=%s scope=%s commit=%s",
			plugin.Name, plugin.Sidecar, plugin.Kind, plugin.Enabled, plugin.Generation,
			plugin.Scope.AppID, plugin.Scope.PathPrefix, plugin.CommitMode)
	}
	for _, f := range sr.FieldFilter {
		log.Printf("[RELOAD]     - %s: strip_headers=%v strip_cookies=%v cookie_domain=%s",
			f.App, f.StripHeaders, f.StripCookies, f.CookieDomain)
	}
	log.Printf("[RELOAD]   Identity Header: %s", sr.Identity.Header)
	log.Printf("[RELOAD]   Sidecars: %d", len(sr.Sidecars.Sidecars))
	log.Printf("[RELOAD] ======================================================")
}

// ============================================================
// Global Reload: 全局配置热加载
// ============================================================

// ReloadServerConfig 全局配置热加载
// 支持选择性重载指定模块，或全量重载所有模块
func (h *Handler) ReloadServerConfig(ctx context.Context, req *pb.ReloadServerConfigRequest) (*pb.ReloadServerConfigResponse, error) {
	if h.cluster != nil {
		return &pb.ReloadServerConfigResponse{Reason: "local file/module reload is disabled in cluster mode; use versioned runtime control API"}, nil
	}
	if err := h.validateAdminToken(req.Token); err != nil {
		return &pb.ReloadServerConfigResponse{Success: false, Reason: err.Error()}, nil
	}

	if h.reloader == nil {
		return &pb.ReloadServerConfigResponse{Success: false, Reason: "global reloader not initialized"}, nil
	}

	// 指定模块重载
	if len(req.Modules) > 0 {
		return h.reloadSpecificModules(req)
	}

	// 全量重载
	report, err := h.reloader.ReloadAll()
	if err != nil {
		return &pb.ReloadServerConfigResponse{
			Success: false,
			Reason:  err.Error(),
		}, nil
	}

	return &pb.ReloadServerConfigResponse{
		Success:   report.AllOK,
		Version:   report.Version,
		Timestamp: report.Timestamp,
		Took:      report.Took,
	}, nil
}

// reloadSpecificModules 选择性重载指定模块
// isRuntimeDeny 判断是否为 Security Runtime 策略拒绝
func isRuntimeDeny(err error) bool {
	return security.IsPolicyDeny(err)
}

func (h *Handler) reloadSpecificModules(req *pb.ReloadServerConfigRequest) (*pb.ReloadServerConfigResponse, error) {
	// 从配置文件加载
	cfg, err := config.LoadServerConfig(h.reloader.CfgPath())
	if err != nil {
		return &pb.ReloadServerConfigResponse{
			Success: false,
			Reason:  fmt.Sprintf("load config: %v", err),
		}, nil
	}

	// 根据请求的模块列表构建重载配置
	var configs []reload.ModuleConfig
	for _, mod := range req.Modules {
		switch mod {
		case "security_runtime":
			// Security Runtime has a dedicated authenticated, versioned write
			// path. Bypassing it here would change live policy without updating
			// the durable control-plane version.
			return &pb.ReloadServerConfigResponse{
				Success: false,
				Reason:  "security_runtime must be updated through ReloadSecurityRuntime",
			}, nil
		case "router_v2":
			if h.r2 != nil && cfg.Router.R2Config != "" {
				if err := h.r2.ReloadFromFile(cfg.Router.R2Config); err != nil {
					log.Printf("[RELOAD] router_v2 failed: %v", err)
					continue
				}
				log.Printf("[RELOAD] router_v2: OK")
			}
		case "fingerprint":
			if h.fpTree != nil {
				mode := cfg.Fingerprint.MatchMode
				if err := h.fpTree.Reload(fingerprint.FingerprintReloadConfig{MatchMode: &mode}); err != nil {
					log.Printf("[RELOAD] fingerprint failed: %v", err)
					continue
				}
				log.Printf("[RELOAD] fingerprint: OK")
			}
		default:
			log.Printf("[RELOAD] unknown module: %s", mod)
		}
	}

	_ = configs // 预留：后续可用于 GlobalReloader 调度

	return &pb.ReloadServerConfigResponse{
		Success:   true,
		Version:   h.reloader.Version() + 1,
		Timestamp: time.Now().UnixMilli(),
	}, nil
}

// GetReloadStatus 获取当前重载状态
func (h *Handler) GetReloadStatus(ctx context.Context, req *pb.GetReloadStatusRequest) (*pb.GetReloadStatusResponse, error) {
	if h.reloader == nil {
		return &pb.GetReloadStatusResponse{}, nil
	}
	return &pb.GetReloadStatusResponse{
		Version:    h.reloader.Version(),
		LastReload: h.reloader.LastReload(),
		CfgPath:    h.reloader.CfgPath(),
	}, nil
}
