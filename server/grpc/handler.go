package grpc

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"Threshold/pkg/config"
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/reload"
	"Threshold/pkg/types"
	"Threshold/pkg/waiter"
	"Threshold/server/admin"
	"Threshold/server/alert"
	"Threshold/server/decision"
	"Threshold/server/dispatch"
	"Threshold/server/fingerprint"
	"Threshold/server/output"
	"Threshold/server/portrait"
	router_v1 "Threshold/server/router/router_v1"
	"Threshold/server/router/router_v2"
	"Threshold/server/security"
	"Threshold/server/token"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Handler struct {
	pb.UnimplementedSecurityProxyServer

	mu          sync.RWMutex
	connections map[string]*types.ConnectionContext

	fpTree     *fingerprint.Tree
	engine     *decision.Engine
	r          *router_v1.Router
	r2         *router_v2.Router
	outputBuf  *output.OutputBuffer
	alertQueue *alert.AlertQueue
	portrait   *portrait.Store
	waiter     *waiter.Waiter
	notifySubs sync.Map
	dm         *dispatch.DispatchManager

	AdminStore *admin.Store
	TokenStore *token.Store

	runtime  security.Runtime
	cfgPath  string
	reloader *reload.GlobalReloader
}

func NewHandler(
	fpTree *fingerprint.Tree,
	engine *decision.Engine,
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
		cfgPath:     cfgPath,
	}
}

// ============================================================
// EstablishConnection
// ============================================================
func (h *Handler) EstablishConnection(ctx context.Context, req *pb.ConnectionInit) (*pb.ConnectionAck, error) {
	log.Printf("EstablishConnection called")
	if req.UserId == "" || req.DeviceUuid == "" {
		return &pb.ConnectionAck{Accepted: false, Reason: "missing user_id or device_uuid"}, nil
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
	connID := fmt.Sprintf("conn-%s-%d", req.DeviceUuid[:8], time.Now().UnixMilli())
	connCtx := &types.ConnectionContext{
		ConnectionID: connID, UserID: req.UserId, DeviceUUID: req.DeviceUuid,
		ConnectedAt: time.UnixMilli(req.Timestamp), IP: req.Ip, Protocol: protocol, TargetAddr: req.TargetAddr,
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

		// ----- 3. 生成请求 ID 并注册 Waiter -----
		reqID := fmt.Sprintf("%s-%d", req.ConnectionId, time.Now().UnixNano())
		respCh := h.waiter.Register(reqID)
		defer h.waiter.Unregister(reqID)

		var decisionResult *types.Decision

		// ----- 4. 决策与分发 -----
		if riskLevel == types.L0 {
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
		} else {
			// L1-L3 交给 DispatchManager 异步处理（内部决策 + 放入 OutputBuffer/AlertQueue）
			// 注意：Enqueue 会阻塞等待 Worker 决策完成并返回 decisionResult
			// Worker 会将消息（含 RequestID）放入 OutputBuffer，最终由 Sender 通过 Waiter 回传响应
			decisionResult = h.dm.Enqueue(parsed, riskLevel, reqID)
			if decisionResult == nil {
				stream.Send(&pb.ProxyResponse{
					ConnectionId: parsed.ConnectionID,
					Status:       pb.Status_RATE_LIMITED,
					Reason:       "dispatch failed",
				})
				continue
			}
			// Worker 已经将消息放入 OutputBuffer/AlertQueue，这里不需要再放
		}

		// ----- 4.5 Security Runtime 转发（如果启用） -----
		if h.runtime != nil && decisionResult.Action == types.ALLOW {
			connID := fmt.Sprintf("grpc-%s-%d", req.DeviceUuid, time.Now().UnixNano())
			resp := h.runtime.Process(&security.ForwardRequest{
				ConnID:     connID,
				DeviceUUID: req.DeviceUuid,
				Target:     connCtx.TargetAddr,
				RawPayload: req.RawHttpRequest,
			})
			if resp.Err != nil {
				if isRuntimeDeny(resp.Err) {
					stream.Send(&pb.ProxyResponse{
						ConnectionId: req.ConnectionId,
						Status:       pb.Status_BLOCKED,
						Reason:       resp.Err.Error(),
					})
				} else {
					stream.Send(&pb.ProxyResponse{
						ConnectionId: req.ConnectionId,
						Status:       pb.Status_RATE_LIMITED,
						Reason:       resp.Err.Error(),
					})
				}
				continue
			}
			stream.Send(&pb.ProxyResponse{
				ConnectionId:    req.ConnectionId,
				Status:          pb.Status_OK,
				RawHttpResponse: resp.Payload,
			})
			continue
		}

		// ----- 5. 阻断处理（不需要等待后端响应） -----
		if decisionResult.Action == types.BLOCK ||
			decisionResult.Action == types.BLOCK_DEVICE ||
			decisionResult.Action == types.BLACKLIST_DEVICE {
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

	// Update portrait: extract summary + aggregate profile
	if err := h.portrait.OnConnectionClose(connCtx); err != nil {
		log.Printf("[PORTRAIT] failed to update on close: %v", err)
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

	tokenStr, expiresAt, err := h.TokenStore.Generate(req.Username, requestedTTL)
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
	if h.TokenStore == nil {
		return fmt.Errorf("token store not initialized")
	}
	if tokenStr == "" {
		return fmt.Errorf("token is required")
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
	if h.runtime == nil {
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: "security runtime not enabled"}, nil
	}

	cfgPath := req.ConfigPath
	if cfgPath == "" {
		cfgPath = h.cfgPath
	}
	if cfgPath == "" {
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: "no config path"}, nil
	}

	cfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		log.Printf("[RELOAD] load config %s: %v", cfgPath, err)
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: fmt.Sprintf("load config: %v", err)}, nil
	}

	rtCfg := cfg.SecurityRuntime.ToSecurityRuntimeConfig()
	if err := h.runtime.Reload(rtCfg); err != nil {
		log.Printf("[RELOAD] runtime reload: %v", err)
		return &pb.ReloadSecurityRuntimeResponse{Success: false, Reason: fmt.Sprintf("reload: %v", err)}, nil
	}

	now := time.Now().UnixMilli()
	logReloadConfig(cfgPath, &cfg.SecurityRuntime)
	return &pb.ReloadSecurityRuntimeResponse{Success: true, ReloadedAt: now}, nil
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
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "cross-app denied") ||
		strings.Contains(msg, "route:") ||
		strings.Contains(msg, "resolve target:")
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
			if h.runtime != nil {
				if err := h.runtime.Reload(cfg.SecurityRuntime.ToSecurityRuntimeConfig()); err != nil {
					log.Printf("[RELOAD] security_runtime failed: %v", err)
					continue
				}
				log.Printf("[RELOAD] security_runtime: OK")
			}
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
