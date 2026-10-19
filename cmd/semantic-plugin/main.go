// semantic-plugin 是仅处理文本叶子的独立语义微服务，不掌握 Agent 的认证和工具权限。
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"Threshold/pkg/proto/pb"
	"Threshold/server/security/semanticservice"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:50061", "gRPC listen address")
	certFile := flag.String("cert", "", "TLS certificate PEM")
	keyFile := flag.String("key", "", "TLS private key PEM")
	clientCA := flag.String("client-ca", "", "client CA PEM; enables required mutual TLS")
	concurrency := flag.Int("max-concurrent", 32, "maximum concurrent RPCs")
	maxReceive := flag.Int("max-recv-bytes", 2<<20, "maximum received RPC bytes")
	flag.Parse()
	if *concurrency < 1 || *concurrency > 4096 || *maxReceive < 1024 || *maxReceive > 16<<20 {
		return errors.New("invalid resource limits")
	}
	if (*certFile == "") != (*keyFile == "") {
		return errors.New("both -cert and -key are required for TLS")
	}
	if *clientCA != "" && *certFile == "" {
		return errors.New("-client-ca requires TLS")
	}
	address, err := net.ResolveTCPAddr("tcp", *listen)
	if err != nil {
		return errors.New("invalid listen address")
	}
	if !address.IP.IsLoopback() && *certFile == "" {
		return errors.New("non-loopback listeners require TLS")
	}
	sem := make(chan struct{}, *concurrency)
	options := []grpc.ServerOption{grpc.MaxRecvMsgSize(*maxReceive), grpc.MaxSendMsgSize(2 << 20), grpc.MaxConcurrentStreams(uint32(*concurrency)), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			return handler(ctx, req)
		default:
			return nil, status.Error(codes.ResourceExhausted, "concurrency limit exceeded")
		}
	})}
	if *certFile != "" {
		certificate, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return errors.New("cannot load TLS certificate/key")
		}
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
		if *clientCA != "" {
			data, err := os.ReadFile(*clientCA)
			if err != nil {
				return errors.New("cannot read client CA")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(data) {
				return errors.New("invalid client CA")
			}
			tlsConfig.ClientCAs = pool
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
		options = append(options, grpc.Creds(credentials.NewTLS(tlsConfig)))
	}
	listener, err := net.ListenTCP("tcp", address)
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}
	defer listener.Close()
	server := grpc.NewServer(options...)
	pb.RegisterAgentSemanticPluginServer(server, semanticservice.NewGRPCServer())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		done := make(chan struct{})
		go func() { server.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			server.Stop()
		}
	}()
	log.Printf("semantic plugin listening on %s (TLS=%t)", listener.Addr(), *certFile != "")
	if err := server.Serve(listener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return errors.New("gRPC server failed")
	}
	return nil
}
