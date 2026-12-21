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
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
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
	cert := flag.String("cert", "", "控制面服务端证书")
	key := flag.String("key", "", "控制面服务端私钥")
	ca := flag.String("client-ca", "", "此集群的订阅客户端 CA")
	admin := flag.String("admin-listen", "", "可选，独立 App 管理入口")
	adminCA := flag.String("admin-ca", "", "管理客户端 CA")
	peers := flag.String("peers", "", "可信管理端点 host:port，逗号分隔")
	gwCA := flag.String("gateway-ca", "", "管理 RPC 上游 CA")
	serverName := flag.String("gateway-name", "", "网关管理证书 SAN")
	flag.Parse()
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
	serve := func(address, trust string, register func(*grpc.Server)) {
		listener, e := net.Listen("tcp", address)
		if e != nil {
			log.Fatal(e)
		}
		conf := &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: roots(trust), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
		s := grpc.NewServer(grpc.Creds(credentials.NewTLS(conf)), grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			ctx, stop := context.WithTimeout(ctx, 15*time.Second)
			defer stop()
			return next(ctx, req)
		}))
		register(s)
		go func() { <-ctx.Done(); s.Stop() }()
		go func() { errors <- s.Serve(listener) }()
	}
	hub := discovery.NewHub()
	serve(*addr, *ca, func(s *grpc.Server) { pb.RegisterGatewayDiscoveryServer(s, &discovery.Service{Hub: hub}) })
	// 管理面默认关闭，绝不使用订阅通道代替管理员凭据。
	if *admin != "" {
		if *serverName == "" || *peers == "" || *adminCA == "" {
			log.Fatal("admin requires gateway-name, peers and admin-ca")
		}
		upstream := &tls.Config{RootCAs: roots(*gwCA), ServerName: *serverName, MinVersion: tls.VersionTLS12}
		apps := &management.Apps{}
		for _, address := range strings.Split(*peers, ",") {
			if _, _, err := net.SplitHostPort(address); err != nil {
				log.Fatal(err)
			}
			conn, err := grpc.NewClient("dns:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(upstream.Clone())), grpc.WithDisableRetry())
			if err != nil {
				log.Fatal(err)
			}
			defer conn.Close()
			apps.Peers = append(apps.Peers, conn)
		}
		serve(*admin, *adminCA, func(s *grpc.Server) { pb.RegisterSecurityProxyServer(s, apps) })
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
