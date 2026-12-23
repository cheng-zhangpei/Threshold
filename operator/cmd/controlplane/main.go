// 独立控制面进程。复用 Operator 模块已有的 Kubernetes 依赖，不启动写协调器。
package main

import (
	"Threshold/controlplane/discovery"
	"Threshold/controlplane/management"
	watch "Threshold/operator/discovery"
	"Threshold/operator/internal/kubeaccess"
	"Threshold/pkg/proto/pb"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	xds "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"golang.org/x/net/netutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"k8s.io/client-go/dynamic"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func roots(path string) *x509.CertPool {
	data, e := os.ReadFile(path)
	pool := x509.NewCertPool()
	if e != nil || !pool.AppendCertsFromPEM(data) {
		log.Fatalf("无法读取 CA: %s", path)
	}
	return pool
}

func main() {
	ns := flag.String("namespace", "", "ThresholdCluster 命名空间")
	name := flag.String("cluster", "", "ThresholdCluster 名称")
	kube := flag.String("kubeconfig", "", "留空使用 Pod 身份")
	addr := flag.String("listen", "127.0.0.1:9443", "Discovery mTLS 入口")
	limits := discoveryLimits{}
	flag.IntVar(&limits.connections, "discovery-max-connections", 1024, "Discovery 已接收 TCP 连接上限，含握手中连接")
	flag.IntVar(&limits.subscriptions, "discovery-max-subscriptions", 1024, "Discovery 全部连接共享的 Watch 上限")
	flag.DurationVar(&limits.interval, "discovery-keepalive-time", time.Minute, "多久未收到数据后发送 HTTP/2 PING")
	flag.DurationVar(&limits.timeout, "discovery-keepalive-timeout", 10*time.Second, "发送 PING 后等待对端响应的时间")
	cert := flag.String("cert", "", "控制面服务端证书")
	key := flag.String("key", "", "控制面服务端私钥")
	ca := flag.String("client-ca", "", "此集群的订阅客户端 CA")
	admin := flag.String("admin-listen", "", "可选，独立业务配置管理入口")
	adminCA := flag.String("admin-ca", "", "管理客户端 CA")
	peers := flag.String("peers", "", "可信管理端点 host:port，逗号分隔")
	auto := flag.Bool("member-peers", false, "按当前 CR 发布的成员自动选择管理节点")
	observe := flag.Bool("observe-load", false, "从可信 peers 采集 TCP 连接负载")
	gwCA := flag.String("gateway-ca", "", "管理 RPC 上游 CA")
	serverName := flag.String("gateway-name", "", "网关管理证书 SAN")
	flag.Parse()
	if limits.connections <= 0 || limits.subscriptions <= 0 || limits.interval < time.Second || limits.timeout <= 0 {
		log.Fatal("discovery limits and timeout must be positive; keepalive time must be >= 1s")
	}
	if *ns == "" || *name == "" {
		log.Fatal("namespace and cluster required")
	}
	cfg, e := kubeaccess.LoadOperator(*kube, *kube == "")
	if e != nil {
		log.Fatal(e)
	}
	client, e := dynamic.NewForConfig(cfg)
	if e != nil {
		log.Fatal(e)
	}
	pair, e := tls.LoadX509KeyPair(*cert, *key)
	if e != nil {
		log.Fatal(e)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	errors := make(chan error, 3)
	serve := func(address, trust string, build func(net.Listener, grpc.ServerOption) (net.Listener, *grpc.Server)) {
		listener, e := net.Listen("tcp", address)
		if e != nil {
			log.Fatal(e)
		}
		conf := &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: roots(trust), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
		listener, s := build(listener, grpc.Creds(credentials.NewTLS(conf)))
		go func() { <-ctx.Done(); s.Stop() }()
		go func() { errors <- s.Serve(listener) }()
	}
	hub := discovery.NewHub()
	serve(*addr, *ca, func(l net.Listener, creds grpc.ServerOption) (net.Listener, *grpc.Server) {
		return limits.server(l, hub, creds)
	})
	// 管理面默认关闭，绝不使用订阅通道代替管理员凭据。
	if *admin != "" || *observe {
		if *auto && *peers != "" {
			log.Fatal("member-peers and peers are exclusive")
		}
		if *serverName == "" || (!*auto && *peers == "") || (*admin != "" && *adminCA == "") {
			log.Fatal("upstream requires gateway-name, peers and gateway-ca; admin also requires admin-ca")
		}
		upstream := &tls.Config{RootCAs: roots(*gwCA), ServerName: *serverName, MinVersion: tls.VersionTLS12}
		apps := &management.Apps{}
		clients := map[string]pb.ClusterControlClient{}
		addresses := strings.Split(*peers, ",")
		if *auto {
			addresses = trustedAddresses(*name, *ns)
		}
		byHost := map[string]grpc.ClientConnInterface{}
		for _, address := range addresses {
			if _, _, err := net.SplitHostPort(address); err != nil {
				log.Fatal(err)
			}
			conn, err := grpc.NewClient("dns:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(upstream.Clone())), grpc.WithDisableRetry())
			if err != nil {
				log.Fatal(err)
			}
			defer conn.Close()
			host, _, _ := net.SplitHostPort(address)
			if _, ok := clients[host]; ok && *observe {
				log.Fatal("duplicate observer peer host")
			}
			clients[host] = pb.NewClusterControlClient(conn)
			byHost[host] = conn
			apps.Peers = append(apps.Peers, conn)
		}
		if *auto {
			apps.Current = func() []management.Member { return eligible(hub.Endpoints(), byHost) }
		}
		if *observe {
			// 仅使用预先配置的管理地址，不把 CR 中的业务地址直接当作 RPC 目标。
			go hub.Observe(ctx, func(ctx context.Context, ep discovery.Endpoint) (*pb.ClusterStatusResponse, error) {
				host, _, _ := net.SplitHostPort(ep.Address)
				peer := clients[host]
				if peer == nil {
					return nil, nil
				}
				return peer.GetStatus(ctx, &pb.ClusterStatusRequest{IncludeLoad: true})
			})
		}
		if *admin != "" {
			apps.CheckOwnership = ownershipCheck(client, *ns, *name)
			serve(*admin, *adminCA, func(l net.Listener, creds grpc.ServerOption) (net.Listener, *grpc.Server) {
				s := grpc.NewServer(creds, grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
					ctx, stop := context.WithTimeout(ctx, 15*time.Second)
					defer stop()
					return next(ctx, req)
				}))
				pb.RegisterSecurityProxyServer(s, apps)
				return l, s
			})
		}
	}
	go func() {
		errors <- watch.Run(ctx, client, *ns, *name, hub, func(e error) { log.Printf("[discovery] %v", e) })
	}()
	select {
	case <-ctx.Done():
	case err := <-errors:
		if ctx.Err() == nil {
			log.Fatalf("control plane stopped: %v", err)
		}
	}
}

type discoveryLimits struct {
	connections, subscriptions int
	interval, timeout          time.Duration
}

func (l discoveryLimits) server(listener net.Listener, hub *discovery.Hub, creds grpc.ServerOption) (net.Listener, *grpc.Server) {
	// 在 TLS 握手前限制 FD。满额时暂停 Accept，已接收的连接关闭才释放名额。
	listener = netutil.LimitListener(listener, l.connections)
	// PING 超时由 gRPC 关闭整个传输层，Watch 感知取消后注销订阅。
	// 单个代理只需要一个 Watch；额外限制单连接并发，避免单连接创建大量 handler。
	s := grpc.NewServer(creds, grpc.KeepaliveParams(keepalive.ServerParameters{Time: l.interval, Timeout: l.timeout}), grpc.MaxConcurrentStreams(8))
	service := &discovery.Service{Hub: hub, MaxSubscriptions: l.subscriptions}
	pb.RegisterGatewayDiscoveryServer(s, service)
	xds.RegisterAggregatedDiscoveryServiceServer(s, service)
	return listener, s
}
