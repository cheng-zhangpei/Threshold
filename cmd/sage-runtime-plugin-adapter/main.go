package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"

	"Threshold/pkg/pki"
	pb "Threshold/pkg/proto/pb"
	"Threshold/server/security/runtimeplugin/sageadapter"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	var listenAddr, sageEndpoint, certFile, keyFile, caFile string
	var allowInsecure bool
	flag.StringVar(&listenAddr, "listen", "127.0.0.1:50062", "RuntimePlugin v1 listen address")
	flag.StringVar(&sageEndpoint, "sage-endpoint", "127.0.0.1:50061", "existing SAGE Runtime v1 endpoint")
	flag.StringVar(&certFile, "cert", "", "adapter server certificate")
	flag.StringVar(&keyFile, "key", "", "adapter server private key")
	flag.StringVar(&caFile, "client-ca", "", "optional CA used to require and verify plugin clients")
	flag.BoolVar(&allowInsecure, "allow-insecure", false, "allow plaintext gRPC for local development")
	flag.Parse()
	if (certFile == "") != (keyFile == "") {
		fmt.Fprintln(os.Stderr, "-cert and -key must be configured together")
		os.Exit(2)
	}
	if certFile == "" && !allowInsecure {
		fmt.Fprintln(os.Stderr, "refusing plaintext adapter startup; pass -allow-insecure only for local development")
		os.Exit(2)
	}
	sageConn, err := grpc.NewClient(sageEndpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("connect SAGE Runtime: %v", err)
	}
	defer sageConn.Close()
	adapter, err := sageadapter.New(pb.NewSageRuntimeClient(sageConn))
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", listenAddr, err)
	}
	var serverOptions []grpc.ServerOption
	if certFile != "" {
		tlsConfig, tlsErr := pki.ServerTLSConfig(certFile, keyFile, caFile)
		if tlsErr != nil {
			log.Fatalf("adapter TLS: %v", tlsErr)
		}
		serverOptions = append(serverOptions, grpc.Creds(credentials.NewTLS(tlsConfig)))
	}
	server := grpc.NewServer(serverOptions...)
	pb.RegisterRuntimePluginServer(server, adapter)
	log.Printf("SAGE Runtime plugin adapter ready: listen=%s sage_endpoint=%s api=%s", listener.Addr(), sageEndpoint, "threshold.runtime.plugin.v1")
	if err := server.Serve(listener); err != nil {
		log.Fatal(err)
	}
}
