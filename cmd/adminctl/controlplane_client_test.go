package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	pb "Threshold/pkg/proto/pb"

	"google.golang.org/grpc"
)

type recordingControlPlaneServer struct {
	pb.UnimplementedSecurityProxyServer
	mu         sync.Mutex
	version    uint64
	upsert     *pb.UpsertAppRequest
	tokenIssue *pb.IssueCrossAppTokenRequest
	registered *pb.RegisterDeviceRequest
	removed    *pb.UnregisterDeviceRequest
}

func (s *recordingControlPlaneServer) ListApps(context.Context, *pb.ListAppsRequest) (*pb.ListAppsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &pb.ListAppsResponse{Version: s.version}, nil
}

func (s *recordingControlPlaneServer) UpsertApp(_ context.Context, req *pb.UpsertAppRequest) (*pb.AppMutationResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsert = req
	s.version++
	return &pb.AppMutationResponse{Success: true, Version: s.version, ConfigSha256: "test-sha256"}, nil
}

func (s *recordingControlPlaneServer) IssueCrossAppToken(_ context.Context, req *pb.IssueCrossAppTokenRequest) (*pb.IssueCrossAppTokenResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenIssue = req
	return &pb.IssueCrossAppTokenResponse{Success: true, CrossAppToken: "issued-token", ConfigVersion: s.version}, nil
}

func (s *recordingControlPlaneServer) RegisterDevice(_ context.Context, req *pb.RegisterDeviceRequest) (*pb.RegisterDeviceResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registered = req
	return &pb.RegisterDeviceResponse{Success: true}, nil
}

func (s *recordingControlPlaneServer) UnregisterDevice(_ context.Context, req *pb.UnregisterDeviceRequest) (*pb.UnregisterDeviceResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removed = req
	return &pb.UnregisterDeviceResponse{Success: true}, nil
}

// TestAdminctlControlPlaneCommands proves that adminctl's argument parsing,
// local admin-token loading and generated gRPC client are wired to the new
// resource APIs. Live Runtime behavior is verified separately by the server
// control-plane acceptance test.
func TestAdminctlControlPlaneCommands(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := &recordingControlPlaneServer{version: 1}
	server := grpc.NewServer()
	pb.RegisterSecurityProxyServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
		<-done
	})

	originalDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	testDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(testDir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(testDir, "data", tokenFile), []byte("admin-e2e-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(testDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(originalDir) })

	address := listener.Addr().String()
	cmdAppUpsert([]string{
		"-server", address,
		"-id", "app-b",
		"-domains", "b.example",
		"-paths", "/api/b/*",
		"-backends", "10.0.2.20:9090",
	})
	cmdCrossToken([]string{
		"issue", "-server", address,
		"-from", "app-a", "-to", "app-b", "-path", "/api/b/jobs", "-method", "post",
	})
	cmdRegister([]string{
		"-server", address, "-uuid", "device-e2e", "-os", "linux", "-ip", "192.0.2.10",
	})
	cmdUnregister([]string{
		"-server", address, "-uuid", "device-e2e", "-os", "linux", "-ip", "192.0.2.10",
	})

	service.mu.Lock()
	defer service.mu.Unlock()
	if service.upsert == nil || service.upsert.GetToken() != "admin-e2e-token" || service.upsert.GetExpectedVersion() != 1 {
		t.Fatalf("adminctl App request was not wired correctly: %#v", service.upsert)
	}
	if got := service.upsert.GetApp(); got.GetId() != "app-b" || len(got.GetBackends()) != 1 || got.GetBackends()[0] != "10.0.2.20:9090" {
		t.Fatalf("adminctl App flags were not encoded correctly: %#v", got)
	}
	if service.tokenIssue == nil || service.tokenIssue.GetToken() != "admin-e2e-token" || service.tokenIssue.GetMethod() != "POST" {
		t.Fatalf("adminctl token request was not wired correctly: %#v", service.tokenIssue)
	}
	if service.registered == nil || service.registered.GetToken() != "admin-e2e-token" || service.registered.GetDeviceUuid() != "device-e2e" {
		t.Fatalf("adminctl device registration was not wired correctly: %#v", service.registered)
	}
	if service.removed == nil || service.removed.GetToken() != "admin-e2e-token" || service.removed.GetDeviceUuid() != "device-e2e" {
		t.Fatalf("adminctl device removal was not wired correctly: %#v", service.removed)
	}
}
