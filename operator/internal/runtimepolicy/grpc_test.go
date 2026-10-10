package runtimepolicy

import (
	"Threshold/pkg/pki"
	pb "Threshold/pkg/proto/pb"
	"context"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

type statusServer struct {
	pb.UnimplementedClusterControlServer
	id, leader uint64
}

func (s *statusServer) GetStatus(context.Context, *pb.ClusterStatusRequest) (*pb.ClusterStatusResponse, error) {
	return &pb.ClusterStatusResponse{Enabled: true, Id: s.id, Leader: s.leader}, nil
}

type tokenServer struct {
	pb.UnimplementedSecurityProxyServer
	calls atomic.Int32
	last  atomic.Value
}

func (s *tokenServer) ListApps(_ context.Context, r *pb.ListAppsRequest) (*pb.ListAppsResponse, error) {
	s.calls.Add(1)
	s.last.Store(r.Token)
	return &pb.ListAppsResponse{Version: 1}, nil
}
func TestVerifiedLeaderSelectionAndTokenRefresh(t *testing.T) {
	t.Run("initial-three", func(t *testing.T) { testVerifiedLeaderSelection(t, []uint64{1, 2, 3}, 1) })
	t.Run("leader-in-recreated-pod", func(t *testing.T) { testVerifiedLeaderSelection(t, []uint64{1, 2, 3, 6, 7}, 3) })
}
func testVerifiedLeaderSelection(t *testing.T, ids []uint64, leaderOrdinal int) {
	ca, e := pki.InitCA(filepath.Join(t.TempDir(), "ca"))
	if e != nil {
		t.Fatal(e)
	}
	cert, e := ca.IssueCert(pki.CertRequest{Type: pki.CertTypeServer, Hosts: []string{"threshold-client.demo.svc.cluster.local"}}, filepath.Join(t.TempDir(), "certs"))
	if e != nil {
		t.Fatal(e)
	}
	conf, e := pki.ServerTLSConfig(cert.CertPath, cert.KeyPath, "")
	if e != nil {
		t.Fatal(e)
	}
	var addresses []string
	var servers []*tokenServer
	for _, id := range ids {
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		server := grpc.NewServer(grpc.Creds(credentials.NewTLS(conf)))
		pb.RegisterClusterControlServer(server, &statusServer{id: id, leader: ids[leaderOrdinal]})
		data := &tokenServer{}
		pb.RegisterSecurityProxyServer(server, data)
		servers = append(servers, data)
		addresses = append(addresses, listener.Addr().String())
		go server.Serve(listener)
		t.Cleanup(server.Stop)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "demo", "threshold")
	os.MkdirAll(dir, 0700)
	raw, _ := os.ReadFile(ca.CertPath)
	os.WriteFile(filepath.Join(dir, "ca.crt"), raw, 0600)
	cr := &unstructured.Unstructured{}
	cr.SetNamespace("demo")
	cr.SetName("threshold")
	if len(ids) > 3 {
		raw := make([]string, len(ids))
		for i, id := range ids {
			raw[i] = fmt.Sprint(id)
		}
		unstructured.SetNestedStringSlice(cr.Object, raw, "status", "membership", "ids")
	}
	connector := &GRPCConnector{Root: root, Address: func(_ *unstructured.Unstructured, i int) string { return addresses[i] }}
	for _, token := range []string{"first-token", "rotated-token"} {
		os.WriteFile(filepath.Join(dir, "token"), []byte(token), 0600)
		session, e := connector.Connect(context.Background(), cr)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = session.List(context.Background()); e != nil {
			t.Fatal(e)
		}
		session.Close()
		if servers[leaderOrdinal].last.Load() != token {
			t.Fatal("没有重新加载 Token")
		}
	}
	for i, server := range servers {
		want := int32(0)
		if i == leaderOrdinal {
			want = 2
		}
		if server.calls.Load() != want {
			t.Fatal("Token 被发送到非 Leader")
		}
	}
	// CA 解析失败时，在建立任何带管理员身份的 RPC 前终止。
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("invalid CA"), 0600)
	if _, e = connector.Connect(context.Background(), cr); e == nil || servers[leaderOrdinal].calls.Load() != 2 {
		t.Fatal("无效 CA 未拒绝")
	}
}
