package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"Threshold/client/collector"
	"Threshold/pkg/dynkey"
	pb "Threshold/pkg/proto/pb"
)

// LocalProxy is a gRPC server for IDV clients and a gRPC client to Threshold server.
type LocalProxy struct {
	pb.UnimplementedSecurityProxyServer
	listenAddr   string
	grpcServer   *grpc.Server
	serverAddr   string
	serverConn   *grpc.ClientConn
	serverClient pb.SecurityProxyClient
	deviceUUID   string
	userID       string
	osType       string
	mu           sync.RWMutex
	connections  map[string]*connState
	dialOpts     []grpc.DialOption // 新增
	dynamicKey   *dynkey.Manager
}

type connState struct {
	connID     string
	deviceUUID string
	userID     string
	osType     string
	ip         string // ← 客户端在 ConnectionInit 中声明的 IP
	collector  *collector.Collector
}

type Config struct {
	ListenAddr string
	ServerAddr string
	DeviceUUID string
	UserID     string
	OSType     string
	DialOpts   []grpc.DialOption // 新增
	DynamicKey *dynkey.Manager
}

func New(cfg Config) *LocalProxy {
	return &LocalProxy{
		listenAddr:  cfg.ListenAddr,
		serverAddr:  cfg.ServerAddr,
		deviceUUID:  cfg.DeviceUUID,
		userID:      cfg.UserID,
		osType:      cfg.OSType,
		connections: make(map[string]*connState),
		dialOpts:    cfg.DialOpts,
		dynamicKey:  cfg.DynamicKey,
	}
}
func (p *LocalProxy) Start() error {
	// 使用传入的 DialOpts，没有则降级为 insecure
	opts := p.dialOpts
	if len(opts) == 0 {
		opts = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	}

	var err error
	p.serverConn, err = grpc.NewClient(p.serverAddr, opts...)
	if err != nil {
		return fmt.Errorf("dial server: %w", err)
	}
	p.serverClient = pb.NewSecurityProxyClient(p.serverConn)
	log.Printf("[CLIENT] connected to server %s", p.serverAddr)

	lis, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	boundAddr := lis.Addr().String()
	p.mu.Lock()
	p.listenAddr = boundAddr
	p.mu.Unlock()
	p.grpcServer = grpc.NewServer()
	pb.RegisterSecurityProxyServer(p.grpcServer, p)
	log.Printf("[CLIENT] proxy listening on %s", boundAddr)
	return p.grpcServer.Serve(lis)
}
func (p *LocalProxy) Stop() {
	if p.grpcServer != nil {
		p.grpcServer.GracefulStop()
	}
	if p.serverConn != nil {
		p.serverConn.Close()
	}
	log.Printf("[CLIENT] stopped")
}

// EstablishConnection
func (p *LocalProxy) EstablishConnection(ctx context.Context, req *pb.ConnectionInit) (*pb.ConnectionAck, error) {
	log.Printf("[CLIENT] EstablishConnection user=%s device=%s", req.UserId, req.DeviceUuid)
	// 设置默认协议：如果未指定，视为 HTTP（IDV Client 场景）
	if req.Protocol == "" {
		req.Protocol = "http"
	}
	if p.dynamicKey != nil {
		nonce, token, signErr := p.dynamicKey.SignConnection(dynkey.ConnectionFacts{
			UserID: req.UserId, DeviceUUID: req.DeviceUuid, IP: req.Ip,
			OSType: req.OsType, Timestamp: req.Timestamp,
			Protocol: req.Protocol, TargetAddr: req.TargetAddr,
		})
		if signErr != nil {
			return nil, signErr
		}
		req.AuthMode = dynkey.ConnectionAuthMode
		req.AuthVersion = dynkey.ConnectionAuthVersion
		req.AuthNonce = nonce
		req.AuthToken = token
	}
	resp, err := p.serverClient.EstablishConnection(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Accepted {
		p.mu.Lock()
		p.connections[resp.ConnectionId] = &connState{
			connID:     resp.ConnectionId,
			deviceUUID: req.DeviceUuid,
			userID:     req.UserId,
			osType:     req.OsType,
			ip:         req.Ip,
			collector:  collector.NewCollector(),
		}
		p.mu.Unlock()
	}
	return resp, nil
}

// ProxyStream
func (p *LocalProxy) ProxyStream(stream pb.SecurityProxy_ProxyStreamServer) error {
	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}

		// 获取连接状态
		p.mu.RLock()
		cs := p.connections[req.ConnectionId]
		p.mu.RUnlock()
		if cs != nil {
			cs.collector.Record("proxy", req.ConnectionId)
		}

		// ---- 注入指纹（HTTP 才注入 Header） ----
		deviceUUID := p.deviceUUID
		osType := p.osType
		clientIP := ""
		if cs != nil {
			deviceUUID = cs.deviceUUID
			osType = cs.osType
			clientIP = cs.ip
		}
		processedData, _ := detectAndInject(req.RawHttpRequest, deviceUUID, osType, clientIP)
		req.RawHttpRequest = processedData
		// ------------------------------------

		// 创建到服务端的 gRPC 流（每个请求独立流）
		serverStream, err := p.serverClient.ProxyStream(context.Background())
		if err != nil {
			log.Printf("[CLIENT] create server stream error: %v", err)
			stream.Send(&pb.ProxyResponse{
				ConnectionId: req.ConnectionId,
				Status:       pb.Status_RATE_LIMITED,
				Reason:       fmt.Sprintf("server error: %v", err),
			})
			continue
		}

		// 发送请求
		if err := serverStream.Send(req); err != nil {
			log.Printf("[CLIENT] send to server error: %v", err)
			stream.Send(&pb.ProxyResponse{
				ConnectionId: req.ConnectionId,
				Status:       pb.Status_RATE_LIMITED,
				Reason:       fmt.Sprintf("send error: %v", err),
			})
			continue
		}
		serverStream.CloseSend()

		// 等待服务端响应
		resp, err := serverStream.Recv()
		if err != nil {
			log.Printf("[CLIENT] recv from server error: %v", err)
			stream.Send(&pb.ProxyResponse{
				ConnectionId: req.ConnectionId,
				Status:       pb.Status_RATE_LIMITED,
				Reason:       fmt.Sprintf("recv error: %v", err),
			})
			continue
		}
		// 将响应转发给 IDV Client
		stream.Send(resp)
	}
}

func (p *LocalProxy) CloseConnection(ctx context.Context, req *pb.ConnectionClose) (*pb.CloseAck, error) {
	p.mu.Lock()
	delete(p.connections, req.ConnectionId)
	p.mu.Unlock()
	return p.serverClient.CloseConnection(ctx, req)
}

func (p *LocalProxy) PullApproved(stream pb.SecurityProxy_PullApprovedServer) error {
	return fmt.Errorf("not implemented on client")
}

func (p *LocalProxy) SubscribeNotify(req *pb.NotifyRequest, stream pb.SecurityProxy_SubscribeNotifyServer) error {
	return fmt.Errorf("not implemented on client")
}

// TODO 这里有些接口是需要管理才可以操作的，比如说将用户注册到白名单，这里后续一定要加上鉴权的操作

func (p *LocalProxy) ListenAddr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.listenAddr
}

func (p *LocalProxy) RegisterDevice(ctx context.Context, req *pb.RegisterDeviceRequest) (*pb.RegisterDeviceResponse, error) {
	return p.serverClient.RegisterDevice(ctx, req)
}

func (p *LocalProxy) UnregisterDevice(ctx context.Context, req *pb.UnregisterDeviceRequest) (*pb.UnregisterDeviceResponse, error) {
	return p.serverClient.UnregisterDevice(ctx, req)
}

func (p *LocalProxy) ListDevices(ctx context.Context, req *pb.ListDevicesRequest) (*pb.ListDevicesResponse, error) {
	return p.serverClient.ListDevices(ctx, req)
}

// injectProxyHeaders replaces every client-supplied X-Proxy identity header
// with values bound to the admitted LocalProxy connection. Preserving an
// existing value would let a local application impersonate another device to
// an upstream that consumes these headers.
func injectProxyHeaders(raw []byte, deviceUUID, osType, clientIP string) ([]byte, error) {
	parts := strings.SplitN(string(raw), "\r\n\r\n", 2)
	lines := strings.Split(parts[0], "\r\n")
	if len(lines) == 0 {
		return raw, fmt.Errorf("invalid HTTP request")
	}
	filtered := []string{lines[0]}
	for _, line := range lines[1:] {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "x-proxy-uuid:") || strings.HasPrefix(lower, "x-proxy-os:") || strings.HasPrefix(lower, "x-proxy-ip:") {
			continue
		}
		filtered = append(filtered, line)
	}

	headers := []struct {
		key   string
		value string
	}{
		{"X-Proxy-UUID", deviceUUID},
		{"X-Proxy-OS", osType},
		{"X-Proxy-IP", clientIP},
	}

	for _, h := range headers {
		if h.value != "" {
			filtered = append(filtered, h.key+": "+h.value)
		}
	}
	result := strings.Join(filtered, "\r\n") + "\r\n\r\n"
	if len(parts) == 2 {
		result += parts[1]
	}
	return []byte(result), nil
}

// injectTCPFingerprint 在 TCP 字节流前添加指纹头（原型）
func injectTCPFingerprint(raw []byte, deviceUUID string) ([]byte, bool) {
	if len(raw) == 0 || deviceUUID == "" {
		return raw, false
	}
	// 构造 payload: [4字节长度][UUID字节]
	uuidBytes := []byte(deviceUUID)
	length := uint32(len(uuidBytes))
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, length)
	injected := append(header, uuidBytes...)
	injected = append(injected, raw...)
	return injected, true
}

// detectAndInject 智能探测并注入指纹
// 返回值: (新数据, 是否修改)
func detectAndInject(raw []byte, deviceUUID, osType, clientIP string) ([]byte, bool) {
	if len(raw) == 0 {
		return raw, false
	}
	switch detectProtocol(raw) {
	case protocolHTTP:
		injected, err := injectProxyHeaders(raw, deviceUUID, osType, clientIP)
		if err != nil {
			log.Printf("[CLIENT] inject HTTP headers error: %v", err)
			return raw, false
		}
		return injected, true
	case protocolTCP:
		// TODO(CHENG) 我认为这里其实没必要注入指纹,指纹在grpc建立连接的时候就已经确立了
		//injected, _ := injectTCPFingerprint(raw, deviceUUID)
		return raw, true
	default:
		// 未知协议，原样返回（安全策略）
		return raw, false
	}
}

const (
	protocolUnknown = iota
	protocolHTTP
	protocolTCP
	// 未来可添加: protocolTLS, protocolSSH, protocolMySQL, ...
)

// detectProtocol 简单探测
func detectProtocol(raw []byte) int {
	// HTTP 方法列表
	methods := [][]byte{
		[]byte("GET "), []byte("POST "), []byte("PUT "),
		[]byte("DELETE "), []byte("PATCH "), []byte("HEAD "),
		[]byte("CONNECT "), []byte("OPTIONS "), []byte("TRACE "),
	}
	for _, m := range methods {
		if len(raw) >= len(m) && string(raw[:len(m)]) == string(m) {
			return protocolHTTP
		}
	}
	// 其他协议探测可在此扩展，例如：
	// if len(raw) >= 3 && raw[0] == 0x16 && raw[1] == 0x03 { return protocolTLS }
	// if len(raw) >= 4 && string(raw[:4]) == "SSH-" { return protocolSSH }
	// 默认非 HTTP 视为普通 TCP
	return protocolTCP
}
