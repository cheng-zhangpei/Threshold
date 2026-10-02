package socks5

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/dynkey"
	"Threshold/pkg/pki"
	pb "Threshold/pkg/proto/pb"

	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type mode2AuthServer struct {
	pb.UnimplementedSecurityProxyServer
	verifier *dynkey.Manager
	accepted atomic.Int32
}

func (s *mode2AuthServer) EstablishConnection(_ context.Context, req *pb.ConnectionInit) (*pb.ConnectionAck, error) {
	facts := dynkey.ConnectionFacts{
		UserID: req.UserId, DeviceUUID: req.DeviceUuid, IP: req.Ip,
		OSType: req.OsType, Timestamp: req.Timestamp,
		Protocol: req.Protocol, TargetAddr: req.TargetAddr,
	}
	if req.AuthMode != dynkey.ConnectionAuthMode || req.AuthVersion != dynkey.ConnectionAuthVersion ||
		!s.verifier.VerifyConnection(facts, req.AuthNonce, req.AuthToken) {
		return &pb.ConnectionAck{Accepted: false, Reason: "dynamic key authentication failed"}, nil
	}
	s.accepted.Add(1)
	return &pb.ConnectionAck{Accepted: true, ConnectionId: "mode2-e2e"}, nil
}

func (s *mode2AuthServer) ProxyStream(stream pb.SecurityProxy_ProxyStreamServer) error {
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	if req.ConnectionId != "mode2-e2e" || !strings.Contains(string(req.RawHttpRequest), "GET /health") {
		return nil
	}
	return stream.Send(&pb.ProxyResponse{
		ConnectionId:    req.ConnectionId,
		Status:          pb.Status_OK,
		RawHttpResponse: []byte("HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nmode2-ok\n"),
	})
}

func (s *mode2AuthServer) CloseConnection(context.Context, *pb.ConnectionClose) (*pb.CloseAck, error) {
	return &pb.CloseAck{}, nil
}

func TestMode2SOCKS5DynamicKeyOverServerAuthenticatedTLS(t *testing.T) {
	verifier := dynkey.NewManagerWithSecret("mode2-e2e-secret", 60, 1)
	signer := dynkey.NewManagerWithSecret("mode2-e2e-secret", 60, 1)
	t.Cleanup(verifier.Stop)
	t.Cleanup(signer.Stop)

	ca, err := pki.InitCA(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	serverBundle, err := ca.IssueCert(pki.CertRequest{
		Type: pki.CertTypeServer, Hosts: []string{"127.0.0.1"},
	}, filepath.Join(t.TempDir(), "certs"))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := pki.ServerTLSConfig(serverBundle.CertPath, serverBundle.KeyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if serverTLS.ClientAuth != tls.NoClientCert {
		t.Fatalf("Mode2 server requested client certificate: %v", serverTLS.ClientAuth)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authServer := &mode2AuthServer{verifier: verifier}
	grpcServer := googlegrpc.NewServer(googlegrpc.Creds(credentials.NewTLS(serverTLS)))
	pb.RegisterSecurityProxyServer(grpcServer, authServer)
	go grpcServer.Serve(lis)
	t.Cleanup(func() { grpcServer.Stop(); _ = lis.Close() })

	clientTLS, err := pki.ClientTLSConfig("", "", ca.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	grpcConn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = grpcConn.Close() })

	gateway := NewGateway("127.0.0.1:0", "mode2-user", "mode2-device", "linux", "192.0.2.20", pb.NewSecurityProxyClient(grpcConn), signer)
	done := make(chan error, 1)
	go func() { done <- gateway.Start() }()
	waitForGateway(t, gateway)
	t.Cleanup(func() { _ = gateway.Stop(); <-done })

	conn, err := net.DialTimeout("tcp", gateway.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodReply); err != nil || methodReply[1] != 0 {
		t.Fatalf("SOCKS method negotiation: reply=%v err=%v", methodReply, err)
	}
	host := "backend.example"
	connectRequest := append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	connectRequest = append(connectRequest, 0, 80)
	if _, err := conn.Write(connectRequest); err != nil {
		t.Fatal(err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(conn, connectReply); err != nil || connectReply[1] != 0 {
		t.Fatalf("SOCKS CONNECT: reply=%v err=%v", connectReply, err)
	}
	if _, err := conn.Write([]byte("GET /health HTTP/1.1\r\nHost: backend.example\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(response), "200 OK") || !strings.Contains(string(response), "mode2-ok") {
		t.Fatalf("unexpected Mode2 response: %q", response)
	}

	wrongSigner := dynkey.NewManagerWithSecret("wrong-mode2-secret", 60, 1)
	t.Cleanup(wrongSigner.Stop)
	badGateway := NewGateway("127.0.0.1:0", "mode2-user", "mode2-device", "linux", "192.0.2.20", pb.NewSecurityProxyClient(grpcConn), wrongSigner)
	badDone := make(chan error, 1)
	go func() { badDone <- badGateway.Start() }()
	waitForGateway(t, badGateway)
	badConn, err := net.DialTimeout("tcp", badGateway.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = badConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := badConn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(badConn, methodReply); err != nil {
		t.Fatal(err)
	}
	if _, err := badConn.Write(connectRequest); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(badConn, connectReply); err != nil {
		t.Fatal(err)
	}
	_ = badConn.Close()
	_ = badGateway.Stop()
	<-badDone
	if connectReply[1] == 0 {
		t.Fatal("SOCKS CONNECT with a wrong dynamic key unexpectedly succeeded")
	}
	if authServer.accepted.Load() != 1 {
		t.Fatalf("accepted connections=%d, want 1", authServer.accepted.Load())
	}
}

func waitForGateway(t *testing.T, gateway *Gateway) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !strings.HasSuffix(gateway.Addr(), ":0") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SOCKS5 gateway did not start")
}
