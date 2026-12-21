package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/config"
	"Threshold/pkg/dynkey"
	"Threshold/pkg/proto/pb"
	"Threshold/server/security/upstream"
	tcp "Threshold/server/tcp_listener"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"
)

const clusterTestSecret = "threshold-cluster-e2e-secret-not-for-production"

func flagReset() { flag.CommandLine = flag.NewFlagSet("cluster-server", flag.ExitOnError) }

type childNode struct {
	dir, config, grpc, peer, tcp string
	cmd                          *exec.Cmd
	log                          *os.File
	client                       pb.SecurityProxyClient
	status                       pb.ClusterControlClient
	conn                         *grpc.ClientConn
}

func unusedAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}
func clusterCertificate(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster-loopback-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// Each child calls the real main(), not a stand-in Handler. Killing a child
// bypasses all deferred cleanup and proves recovery through actual startup.
func TestClusterServerHelper(t *testing.T) {
	path := os.Getenv("THRESHOLD_SERVER_CLUSTER_HELPER")
	if path == "" {
		t.Skip("subprocess helper")
	}
	os.Args = []string{os.Args[0], "-config", path}
	flagReset()
	main()
}

func startChild(t *testing.T, n *childNode) {
	t.Helper()
	logFile, err := os.OpenFile(filepath.Join(n.dir, "child-output.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n.log = logFile
	n.cmd = exec.Command(os.Args[0], "-test.run=^TestClusterServerHelper$")
	n.cmd.Dir = n.dir
	n.cmd.Env = append(os.Environ(), "THRESHOLD_SERVER_CLUSTER_HELPER="+n.config, "THRESHOLD_MASTER_SECRET="+clusterTestSecret, "THRESHOLD_RAFT_SECRET="+clusterTestSecret)
	n.cmd.Stdout = logFile
	n.cmd.Stderr = logFile
	if err := n.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if n.conn == nil {
		conn, err := grpc.NewClient(n.grpc, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		n.conn = conn
		n.client = pb.NewSecurityProxyClient(conn)
		n.status = pb.NewClusterControlClient(conn)
	}
}
func stopChild(n *childNode) {
	if n.cmd != nil {
		n.cmd.Process.Kill()
		n.cmd.Wait()
		n.log.Close()
		n.cmd = nil
	}
}
func eventually(t *testing.T, message string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal(message)
}

func TestThreeServerProcessesRealPolicyConsensus(t *testing.T) {
	testServerProcessesRealPolicyConsensus(t, false)
}

// Exercise the public membership/config APIs during expansion, rather than
// bootstrapping five voters from YAML and calling that a dynamic scale-out.
func TestFiveServerProcessesExpansionFailoverConfig(t *testing.T) {
	testServerProcessesRealPolicyConsensus(t, true)
}

func TestThreeServerProcessesStrictRelaxedSecurity(t *testing.T) {
	testServerProcessesRealPolicyConsensus(t, false, true)
}

func testServerProcessesRealPolicyConsensus(t *testing.T, expandToFive bool, securityModes ...bool) {
	if testing.Short() {
		t.Skip("three real server processes")
	}
	root := t.TempDir()
	var backendA, backendB atomic.Int64
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { backendA.Add(1); fmt.Fprint(w, "BACKEND_A") }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { backendB.Add(1); fmt.Fprint(w, "BACKEND_B") }))
	defer b.Close()
	aAddr, bAddr := strings.TrimPrefix(a.URL, "http://"), strings.TrimPrefix(b.URL, "http://")
	nodes := map[uint64]*childNode{}
	blocked := map[uint64]*atomic.Bool{}
	for id := uint64(1); id <= 3; id++ {
		dir := filepath.Join(root, fmt.Sprint(id))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		nodes[id] = &childNode{dir: dir, config: filepath.Join(dir, "server.yaml"), grpc: unusedAddress(t), peer: unusedAddress(t), tcp: unusedAddress(t)}
		blocked[id] = &atomic.Bool{}
	}
	// Reverse proxies inject real network partitions into every Raft and
	// ReadIndex HTTP exchange. Client gRPC/TLS ports remain reachable.
	peers := map[uint64]map[uint64]string{}
	for from := uint64(1); from <= 3; from++ {
		peers[from] = map[uint64]string{}
		for to := uint64(1); to <= 3; to++ {
			if from == to {
				peers[from][to] = nodes[to].peer
				continue
			}
			source, dest := from, to
			target, _ := url.Parse("http://" + nodes[to].peer)
			proxy := httputil.NewSingleHostReverseProxy(target)
			proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) { http.Error(w, "peer unavailable", 503) }
			relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if blocked[source].Load() || blocked[dest].Load() {
					http.Error(w, "partition", 503)
					return
				}
				proxy.ServeHTTP(w, r)
			}))
			defer relay.Close()
			peers[from][to] = strings.TrimPrefix(relay.URL, "http://")
		}
	}
	for id, n := range nodes {
		cert, key := clusterCertificate(t, n.dir)
		cfg := config.DefaultServerConfig()
		cfg.Router.Enabled = true
		cfg.Router.R2Config = ""
		cfg.Dispatch.Enabled = false
		cfg.Portrait.Enable = false
		cfg.Output.SenderEnable = false
		cfg.GRPC.ListenAddr = n.grpc
		cfg.GRPC.DynamicKey.Enabled = true
		cfg.Fingerprint.MatchMode = "standard"
		cfg.Fingerprint.DBPath = "./data/fingerprint.db"
		cfg.WALDir = "./data/wal"
		cfg.SecurityRuntime.Enabled = true
		cfg.SecurityRuntime.Upstream.Apps = []upstream.AppConfig{{ID: "app", Domains: []string{"app.test"}, Paths: []string{"/"}, Backends: []string{aAddr}, Subnet: "127.0.0.0/8"}}
		cfg.Distributed.Enabled = true
		cfg.Distributed.NodeID = fmt.Sprintf("node-%d", id)
		cfg.Distributed.DataDir = "./data/raft"
		cfg.Distributed.Raft = config.RaftConfig{Enabled: true, ID: id, GroupID: "e2e", Listen: n.peer, Peers: peers[id], SecretEnv: "THRESHOLD_RAFT_SECRET", TickMS: 100, AllowLoopbackPlaintext: true}
		cfg.DirectConnect.Enabled = true
		cfg.DirectConnect.ListenAddr = n.tcp
		cfg.DirectConnect.CertFile = cert
		cfg.DirectConnect.KeyFile = key
		cfg.DirectConnect.CACertFile = ""
		cfg.DirectConnect.DynamicKey.Enabled = true
		raw, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(n.config, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, n := range nodes {
			stopChild(n)
			if n.conn != nil {
				n.conn.Close()
			}
			if t.Failed() {
				raw, _ := os.ReadFile(filepath.Join(n.dir, "child-output.log"))
				t.Logf("node %s log:\n%s", n.dir, raw)
			}
		}
	}()
	for _, n := range nodes {
		startChild(t, n)
	}
	status := func(id uint64) *pb.ClusterStatusResponse {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		r, _ := nodes[id].status.GetStatus(ctx, &pb.ClusterStatusRequest{})
		return r
	}
	var leader uint64
	eventually(t, "three processes failed to elect", func() bool {
		for id := range nodes {
			r := status(id)
			if r != nil && r.Leader != 0 {
				leader = r.Leader
				return true
			}
		}
		return false
	})
	cli := filepath.Join(root, "adminctl.exe")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", cli, "../adminctl")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("adminctl build: %v %s", err, out)
	}
	cliDir := filepath.Join(root, "admin")
	os.MkdirAll(cliDir, 0700)
	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(cli, args...)
		cmd.Dir = cliDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("adminctl %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	// Building the real CLI can take longer than an election under a loaded
	// race run. Discover a CURRENT leader after the build, not a cached ID.
	eventually(t, "no ready leader after CLI build", func() bool {
		for id := range nodes {
			r := status(id)
			if r != nil && r.Leader == id {
				client := &http.Client{Timeout: 4 * time.Second}
				res, err := client.Get("http://" + nodes[id].peer + "/health/ready")
				if err != nil {
					continue
				}
				res.Body.Close()
				if res.StatusCode == 200 {
					leader = id
					return true
				}
			}
		}
		return false
	})
	eventually(t, "leader bootstrap not ready", func() bool {
		raw, err := os.ReadFile(filepath.Join(nodes[leader].dir, "data/admin_passcode.txt"))
		return err == nil && len(raw) > 0
	})
	passcode, _ := os.ReadFile(filepath.Join(nodes[leader].dir, "data/admin_passcode.txt"))
	runCLI("init", "-server", nodes[leader].grpc, "-passcode", string(passcode), "-user", "admin", "-pass", "cluster-test-password")
	runCLI("login", "-server", nodes[leader].grpc, "-user", "admin", "-pass", "cluster-test-password")
	runCLI("register", "-server", nodes[leader].grpc, "-uuid", "cluster-device", "-os", "linux", "-ip", "127.0.0.1")
	rawToken, _ := os.ReadFile(filepath.Join(cliDir, "data", "admin.token"))
	adminToken := strings.TrimSpace(string(rawToken))
	// 公共 RPC 必须拒绝缺版本/过期版本，不能把这些请求提交为成员日志。
	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		view, err := nodes[leader].status.GetMembership(ctx, &pb.ClusterMembershipRequest{Token: adminToken})
		if err != nil || view.ConfVersion == nil {
			cancel()
			t.Fatalf("member version unavailable: %v", err)
		}
		for _, missing := range []bool{true, false} {
			req := &pb.ClusterMemberRequest{Token: adminToken, RequestId: fmt.Sprintf("invalid-version-%t", missing), Action: "remove", MemberId: 3}
			code := "expected_conf_version_required"
			if !missing {
				bad := view.GetConfVersion() + 1
				req.ExpectedConfVersion = &bad
				code = "conf_version_conflict"
			}
			reply, err := nodes[leader].status.ChangeMember(ctx, req)
			if err != nil || reply.Success || reply.Code != code {
				cancel()
				t.Fatalf("invalid member version accepted: %+v %v", reply, err)
			}
		}
		after, err := nodes[leader].status.GetMembership(ctx, &pb.ClusterMembershipRequest{Token: adminToken})
		cancel()
		if err != nil || after.GetConfVersion() != view.GetConfVersion() || len(after.Members) != 3 {
			t.Fatalf("rejected request changed membership: %+v %v", after, err)
		}
	}
	// 新成员查询用于 Operator 的阶段判断；必须经管理员认证，不能把
	// GetStatus 的匿名发现接口当成可直接用来编排的权威拓扑。
	assertMembership := func(expected int, learner uint64) {
		t.Helper()
		current := uint64(0)
		eventually(t, "membership query leader discovery", func() bool {
			for id, n := range nodes {
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				status, err := n.status.GetStatus(ctx, &pb.ClusterStatusRequest{})
				cancel()
				if err == nil && status.Leader == id {
					current = id
					return true
				}
			}
			return false
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		view, err := nodes[current].status.GetMembership(ctx, &pb.ClusterMembershipRequest{Token: adminToken})
		if err != nil || len(view.GetMembers()) != expected || view.GetLeader() != current {
			t.Fatalf("membership query mismatch: %+v %v", view, err)
		}
		if learner != 0 {
			found := false
			for _, m := range view.Members {
				if m.Id == learner && m.Learner {
					found = true
				}
			}
			if !found {
				t.Fatal("learner absent from authoritative view")
			}
		}
	}
	assertMembership(3, 0)
	{
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := nodes[leader].status.GetMembership(ctx, &pb.ClusterMembershipRequest{}); err == nil {
			t.Fatal("anonymous membership query accepted")
		}
	}
	manager := dynkey.NewManagerWithSecret(clusterTestSecret, 60, 1)
	defer manager.Stop()
	request := func(id uint64) (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		init := &pb.ConnectionInit{UserId: "user", DeviceUuid: "cluster-device", Ip: "127.0.0.1", OsType: "linux", Timestamp: time.Now().UnixMilli(), Protocol: "http", TargetAddr: aAddr, AuthMode: dynkey.ConnectionAuthMode, AuthVersion: dynkey.ConnectionAuthVersion}
		init.AuthNonce, init.AuthToken, _ = manager.SignConnection(dynkey.ConnectionFacts{UserID: init.UserId, DeviceUUID: init.DeviceUuid, IP: init.Ip, OSType: init.OsType, Timestamp: init.Timestamp, Protocol: init.Protocol, TargetAddr: init.TargetAddr})
		ack, err := nodes[id].client.EstablishConnection(ctx, init)
		if err != nil || !ack.Accepted {
			return "", false
		}
		stream, err := nodes[id].client.ProxyStream(ctx)
		if err != nil {
			return "", false
		}
		err = stream.Send(&pb.ProxyRequest{ConnectionId: ack.ConnectionId, DeviceUuid: init.DeviceUuid, UserId: init.UserId, RawHttpRequest: []byte("GET /value HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")})
		if err != nil {
			return "", false
		}
		response, err := stream.Recv()
		stream.CloseSend()
		if err != nil || response.Status != pb.Status_OK {
			return "", false
		}
		return string(response.RawHttpResponse), true
	}
	for id := range nodes {
		eventually(t, "initial real backend A not reached", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_A") })
	}
	// CLI performs the production App API, not a test-only storage mutation.
	runCLI("app", "upsert", "-server", nodes[leader].grpc, "-id", "app", "-domains", "app.test", "-paths", "/", "-subnet", "127.0.0.0/8", "-backends", bAddr)
	for id := range nodes {
		eventually(t, "committed route did not reach backend B", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
	}
	if adminToken == "" {
		t.Fatal("adminctl token missing")
	}
	// 同一意图重复提交，所有调用取得同一版本。另一个不同意图用同样
	// 的旧基线必须被拒绝，而不是借用成功回执覆盖当前配置。
	var winners atomic.Int64
	var concurrent sync.WaitGroup
	for i := 0; i < 12; i++ {
		concurrent.Add(1)
		go func() {
			defer concurrent.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r, err := nodes[leader].client.UpsertApp(ctx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: 2, App: &pb.AppResource{Id: "app", Domains: []string{"app.test"}, Paths: []string{"/"}, Subnet: "127.0.0.0/8", Backends: []string{bAddr}}})
			if err == nil && r.Success && r.Version == 3 && r.ConfigSha256 != "" {
				winners.Add(1)
			}
		}()
	}
	concurrent.Wait()
	if winners.Load() != 12 {
		t.Fatalf("identical App retry receipts=%d, want 12", winners.Load())
	}
	staleCtx, staleCancel := context.WithTimeout(context.Background(), 5*time.Second)
	stale, staleErr := nodes[leader].client.UpsertApp(staleCtx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: 2, App: &pb.AppResource{Id: "app", Backends: []string{aAddr}}})
	staleCancel()
	if staleErr != nil || stale.Success {
		t.Fatalf("stale different intent: %v %v", stale, staleErr)
	}
	health := func(id uint64, path string) int {
		client := &http.Client{Timeout: 4 * time.Second}
		response, err := client.Get("http://" + nodes[id].peer + "/health/" + path)
		if err != nil {
			return 0
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	for id := range nodes {
		eventually(t, "healthy replica never ready", func() bool { return health(id, "ready") == 200 })
	}
	// A login on a follower verifies shared credentials. It cannot mint a token
	// independently; the write is explicitly rejected as not-leader.
	for id := range nodes {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		r, err := nodes[id].client.ListApps(ctx, &pb.ListAppsRequest{Token: adminToken})
		cancel()
		if err != nil || r.Version < 2 {
			t.Fatalf("replicated admin token/route missing on %d: %+v %v", id, r, err)
		}
	}
	if len(securityModes) > 0 && securityModes[0] {
		// Change the COMMON versioned posture via the real adminctl reload API.
		// Never edit each Pod's own startup YAML to emulate a dynamic change.
		modeVersion := uint64(3)
		applyMode := func(current uint64, mode string) {
			t.Helper()
			raw, err := os.ReadFile(nodes[1].config)
			if err != nil {
				t.Fatal(err)
			}
			var cfg config.ServerConfig
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.SecurityRuntime.ClusterSecurity.Mode = mode
			cfg.SecurityRuntime.Upstream.Apps[0].Backends = []string{bAddr}
			raw, err = yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "submitted-mode.yaml")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			runCLI("reload", "-server", nodes[current].grpc, "-config", path, "-expected-version", fmt.Sprint(modeVersion))
			modeVersion++
		}
		assertModePublished := func(id uint64, mode string) {
			t.Helper()
			eventually(t, "mode publication missing", func() bool {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				r, err := nodes[id].client.ListApps(ctx, &pb.ListAppsRequest{Token: adminToken})
				if err != nil || r.Version != modeVersion {
					return false
				}
				// ListApps goes through Sync, thus confirms the entire common
				// policy generation is locally materialized. Check its mode log.
				logRaw, _ := os.ReadFile(filepath.Join(nodes[id].dir, "child-output.log"))
				for _, line := range strings.Split(string(logRaw), "\n") {
					if strings.Contains(line, "cluster security published: mode="+mode) && strings.Contains(line, fmt.Sprintf("runtime_version=%d", modeVersion)) {
						return true
					}
				}
				return false
			})
		}
		findHealthyLeader := func(exclude uint64) uint64 {
			var found uint64
			eventually(t, "no healthy majority leader", func() bool {
				for id := uint64(1); id <= 3; id++ {
					if id == exclude {
						continue
					}
					r := status(id)
					if r != nil && r.Leader == id && health(id, "ready") == 200 {
						found = id
						return true
					}
				}
				return false
			})
			return found
		}
		leader = findHealthyLeader(0)
		applyMode(leader, config.ClusterSecurityRelaxed)
		for id := uint64(1); id <= 3; id++ {
			assertModePublished(id, config.ClusterSecurityRelaxed)
		}
		// Invalid mode and stale version must not silently weaken security or
		// overwrite the shared posture, even though data-plane reads are local.
		for _, raw := range [][]byte{[]byte("security_runtime:\n  enabled: true\n  cluster_security:\n    mode: typo\n"), []byte("security_runtime:\n  enabled: true\n")} {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			r, err := nodes[leader].client.ReloadSecurityRuntime(ctx, &pb.ReloadSecurityRuntimeRequest{Token: adminToken, ExpectedVersion: modeVersion - 1, ConfigYaml: raw})
			cancel()
			if err == nil && r.Success {
				t.Fatal("invalid/stale mode mutation succeeded")
			}
		}
		for _, n := range nodes {
			stopChild(n)
		}
		for _, n := range nodes {
			startChild(t, n)
		}
		for id := uint64(1); id <= 3; id++ {
			assertModePublished(id, config.ClusterSecurityRelaxed)
		}
		leader = findHealthyLeader(0)
		blocked[leader].Store(true)
		if health(leader, "live") != 200 || health(leader, "ready") != 503 {
			t.Fatal("relaxed mode weakened readiness")
		}
		if raw, ok := request(leader); !ok || !strings.Contains(raw, "BACKEND_B") {
			t.Fatal("relaxed partition did not use local policy")
		}
		newLeader := findHealthyLeader(leader)
		runCLI("unregister", "-server", nodes[newLeader].grpc, "-uuid", "cluster-device")
		for id := uint64(1); id <= 3; id++ {
			if id != leader {
				// Relaxed followers do not promise immediate visibility when a
				// write returns on the leader. First prove local publication via
				// strict management Sync, then require business rejection.
				eventually(t, "healthy relaxed replica never applied revocation", func() bool {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					r, err := nodes[id].client.ListDevices(ctx, &pb.ListDevicesRequest{Token: adminToken})
					return err == nil && len(r.Devices) == 0
				})
				if _, ok := request(id); ok {
					t.Fatal("majority did not revoke device")
				}
			}
		}
		if raw, ok := request(leader); !ok || !strings.Contains(raw, "BACKEND_B") {
			t.Fatal("relaxed stale-policy window was not exercised")
		}
		if !streamProbe(t, nodes[leader].tcp, bAddr, manager) {
			t.Fatal("relaxed v3 admission still forced quorum")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		r, err := nodes[leader].client.RegisterDevice(ctx, &pb.RegisterDeviceRequest{Token: adminToken, DeviceUuid: "forbidden-minority", OsType: "linux", Ip: "127.0.0.1"})
		cancel()
		if err == nil && r.Success {
			t.Fatal("relaxed minority accepted management mutation")
		}
		applyMode(newLeader, config.ClusterSecurityStrict)
		// The disconnected replica CANNOT learn a mode tightening out of thin
		// air; explicitly preserve and test that boundary rather than claiming
		// cluster-wide strictness as soon as the majority accepted the change.
		if _, ok := request(leader); !ok {
			t.Fatal("isolated replica unexpectedly learned new mode")
		}
		blocked[leader].Store(false)
		for id := uint64(1); id <= 3; id++ {
			assertModePublished(id, config.ClusterSecurityStrict)
			if _, ok := request(id); ok {
				t.Fatal("healed node admitted revoked device")
			}
			if streamProbe(t, nodes[id].tcp, bAddr, manager) {
				t.Fatal("strict v3 admitted revoked device")
			}
		}
		leader = findHealthyLeader(0)
		runCLI("register", "-server", nodes[leader].grpc, "-uuid", "cluster-device", "-os", "linux", "-ip", "127.0.0.1")
		for id := uint64(1); id <= 3; id++ {
			eventually(t, "strict recovery backend missing", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
		}
		blocked[leader].Store(true)
		before := backendA.Load() + backendB.Load()
		if _, ok := request(leader); ok {
			t.Fatal("strict mode reused a local policy under partition")
		}
		if streamProbe(t, nodes[leader].tcp, bAddr, manager) {
			t.Fatal("strict v3 bypassed quorum")
		}
		if backendA.Load()+backendB.Load() != before {
			t.Fatal("strict partition caused backend effect")
		}
		blocked[leader].Store(false)
		for id := uint64(1); id <= 3; id++ {
			eventually(t, "strict readiness did not recover", func() bool { return health(id, "ready") == 200 })
		}
		t.Logf("mode evidence: adminctl strict->relaxed->strict, restart, stale-revocation window, management denied on minority, Mode2/v3 actual backend effects; version=%d", modeVersion)
		return
	}
	blocked[leader].Store(true)
	liveCode, readyCode := health(leader, "live"), health(leader, "ready")
	if liveCode != 200 || readyCode != 503 {
		t.Fatalf("partition must fail readiness, not liveness: live=%d ready=%d", liveCode, readyCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	minority, minorityErr := nodes[leader].client.UpsertApp(ctx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: 3, App: &pb.AppResource{Id: "app", Backends: []string{aAddr}}})
	cancel()
	if minorityErr == nil && minority.Success {
		t.Fatal("minority committed an App mutation")
	}
	before := backendA.Load() + backendB.Load()
	if _, ok := request(leader); ok {
		t.Fatal("isolated old leader served using stale policy")
	}
	if backendA.Load()+backendB.Load() != before {
		t.Fatal("isolated request reached backend")
	}
	var newLeader uint64
	eventually(t, "majority failed to replace isolated leader", func() bool {
		for id := range nodes {
			if id == leader {
				continue
			}
			r := status(id)
			if r != nil && r.Leader != 0 && r.Leader != leader {
				newLeader = r.Leader
				return true
			}
		}
		return false
	})
	runCLI("unregister", "-server", nodes[newLeader].grpc, "-uuid", "cluster-device")
	for id := range nodes {
		if id == leader {
			continue
		}
		if _, ok := request(id); ok {
			t.Fatal("majority did not revoke device")
		}
	}
	blocked[leader].Store(false)
	eventually(t, "healed old leader did not receive revocation", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		r, err := nodes[leader].client.ListDevices(ctx, &pb.ListDevicesRequest{Token: adminToken})
		return err == nil && len(r.Devices) == 0
	})
	if _, ok := request(leader); ok {
		t.Fatal("healed replica admitted revoked device")
	}
	// Re-register, then SIGKILL-style termination/restart of one replica.
	runCLI("register", "-server", nodes[newLeader].grpc, "-uuid", "cluster-device", "-os", "linux", "-ip", "127.0.0.1")
	victim := leader
	stopChild(nodes[victim])
	startChild(t, nodes[victim])
	eventually(t, "restarted server lost committed route/admin/device state", func() bool { raw, ok := request(victim); return ok && strings.Contains(raw, "BACKEND_B") })
	// Real TLS + v3 + dynamic-key + Stream V1 reaches a real HTTP backend.
	for id := range nodes {
		if !streamProbe(t, nodes[id].tcp, bAddr, manager) {
			t.Fatalf("v3 stream failed on %d", id)
		}
	}
	runCLI("unregister", "-server", nodes[newLeader].grpc, "-uuid", "cluster-device")
	for id := range nodes {
		if streamProbe(t, nodes[id].tcp, bAddr, manager) {
			t.Fatalf("v3 stream admitted revoked device on %d", id)
		}
	}
	// A genuinely new process joins by the public adminctl ConfChange path.
	// It must recover credentials, token, routing and revocation from the group.
	if expandToFive {
		// Keep the original three-node fault scenarios above. Then interleave
		// learner registration, leader crashes and real App mutations below.
		findLeader := func() uint64 {
			var found uint64
			eventually(t, "no ready current leader", func() bool {
				for member, n := range nodes {
					if n.cmd == nil {
						continue
					}
					r := status(member)
					if r != nil && r.Leader == member && health(member, "ready") == 200 {
						found = member
						return true
					}
				}
				return false
			})
			return found
		}
		version := uint64(3)
		assertConfig := func(member uint64, backend string) {
			t.Helper()
			eventually(t, fmt.Sprintf("node %d config version/backend mismatch", member), func() bool {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				r, err := nodes[member].client.ListApps(ctx, &pb.ListAppsRequest{Token: adminToken})
				return err == nil && r.Version == version && len(r.Apps) == 1 && len(r.Apps[0].Backends) == 1 && r.Apps[0].Backends[0] == backend
			})
		}
		changeBackend := func(backend string) {
			t.Helper()
			current := findLeader()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r, err := nodes[current].client.UpsertApp(ctx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: version, App: &pb.AppResource{Id: "app", Domains: []string{"app.test"}, Paths: []string{"/"}, Subnet: "127.0.0.0/8", Backends: []string{backend}}})
			if err != nil || !r.Success {
				t.Fatalf("post-failover config update: %+v %v", r, err)
			}
			version++
		}
		for member := uint64(4); member <= 5; member++ {
			dir := filepath.Join(root, fmt.Sprint(member))
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			n := &childNode{dir: dir, config: filepath.Join(dir, "server.yaml"), grpc: unusedAddress(t), peer: unusedAddress(t), tcp: unusedAddress(t)}
			nodes[member] = n
			var cfg config.ServerConfig
			raw, err := os.ReadFile(nodes[findLeader()].config)
			if err != nil {
				t.Fatal(err)
			}
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg.GRPC.ListenAddr = n.grpc
			cfg.DirectConnect.ListenAddr = n.tcp
			cfg.DirectConnect.CertFile, cfg.DirectConnect.KeyFile = clusterCertificate(t, dir)
			cfg.Distributed.NodeID = fmt.Sprintf("node-%d", member)
			cfg.Distributed.Raft.ID, cfg.Distributed.Raft.Listen, cfg.Distributed.Raft.Join = member, n.peer, true
			cfg.Distributed.Raft.Peers = map[uint64]string{}
			for id, other := range nodes {
				cfg.Distributed.Raft.Peers[id] = other.peer
			}
			raw, err = yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(n.config, raw, 0600); err != nil {
				t.Fatal(err)
			}
			startChild(t, n)
			current := findLeader()
			runCLI("cluster", "add-learner", "-server", nodes[current].grpc, "-id", fmt.Sprint(member), "-endpoint", n.peer, "-request-id", fmt.Sprintf("expand-add-%d", member))
			assertMembership(int(member), member)
			eventually(t, "new learner never ready", func() bool { return health(member, "ready") == 200 })
			assertConfig(member, bAddr)
			// Crash the leader while the new member is STILL a learner. Existing
			// voters must elect; the learner must not supply a spurious quorum.
			stopChild(nodes[current])
			if replacement := findLeader(); replacement == current {
				t.Fatal("crashed leader did not change")
			}
			changeBackend(aAddr)
			assertConfig(member, aAddr)
			startChild(t, nodes[current])
			for id := range nodes {
				assertConfig(id, aAddr)
			}
			current = findLeader()
			runCLI("cluster", "promote", "-server", nodes[current].grpc, "-id", fmt.Sprint(member), "-request-id", fmt.Sprintf("expand-promote-%d", member))
			assertMembership(int(member), 0)
			stopChild(n)
			startChild(t, n)
			eventually(t, "promoted voter restart not ready", func() bool { return health(member, "ready") == 200 })
			// Restore a registered device and check actual HTTP effects on ALL
			// members, including each newly promoted node, not just ListApps.
			current = findLeader()
			runCLI("register", "-server", nodes[current].grpc, "-uuid", "cluster-device", "-os", "linux", "-ip", "127.0.0.1")
			for id := range nodes {
				eventually(t, "expanded member did not use backend A", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_A") })
			}
			changeBackend(bAddr)
			for id := range nodes {
				assertConfig(id, bAddr)
				eventually(t, "expanded member did not use backend B", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
			}
		}
		// Five voters need three acknowledgements. Kill two (including the
		// current leader), prove a NEW config write succeeds on the survivors.
		first := findLeader()
		stopChild(nodes[first])
		var second uint64
		for id := range nodes {
			if id != first {
				second = id
				break
			}
		}
		stopChild(nodes[second])
		changeBackend(aAddr)
		for id, n := range nodes {
			if n.cmd != nil {
				assertConfig(id, aAddr)
				eventually(t, "three-of-five failed real traffic", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_A") })
			}
		}
		third := findLeader()
		stopChild(nodes[third])
		beforeEffects := backendA.Load() + backendB.Load()
		for id, n := range nodes {
			if n.cmd == nil {
				continue
			}
			if health(id, "live") != 200 || health(id, "ready") != 503 {
				t.Fatal("two-of-five probe boundary violated")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			r, err := n.client.UpsertApp(ctx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: version, App: &pb.AppResource{Id: "app", Backends: []string{bAddr}}})
			cancel()
			if err == nil && r.Success {
				t.Fatal("two-of-five acknowledged config mutation")
			}
			if _, ok := request(id); ok {
				t.Fatal("two-of-five admitted business request")
			}
		}
		if backendA.Load()+backendB.Load() != beforeEffects {
			t.Fatal("quorum-less request caused backend effect")
		}
		for _, id := range []uint64{first, second, third} {
			startChild(t, nodes[id])
		}
		for id := range nodes {
			assertConfig(id, aAddr)
		}
		// Full restart must recover five-voter membership, versions and policy
		// from disk despite every original YAML still listing just three peers.
		for _, n := range nodes {
			stopChild(n)
		}
		for _, n := range nodes {
			startChild(t, n)
		}
		for id := range nodes {
			assertConfig(id, aAddr)
			eventually(t, "five-node full restart lost route", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_A") })
		}
		changeBackend(bAddr)
		for id := range nodes {
			assertConfig(id, bAddr)
			if !streamProbe(t, nodes[id].tcp, bAddr, manager) {
				t.Fatalf("expanded node %d v3 data plane failed", id)
			}
		}
		// 真实 RPC 转移：先让最高序号 voter 成为 Leader，再转移到保留节点。
		// accepted 只代表请求受理；必须等待重新发现的 Leader 才能开始缩容。
		transferTo := func(target uint64) {
			current := findLeader()
			if current == target {
				return
			}
			eventually(t, "leader transfer RPC not accepted", func() bool {
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				view, err := nodes[current].status.GetMembership(ctx, &pb.ClusterMembershipRequest{Token: adminToken})
				if err != nil {
					return false
				}
				bad, err := nodes[current].status.TransferLeader(ctx, &pb.ClusterTransferRequest{Token: "invalid-admin-token", ExpectedLeader: current, TargetId: target, ExpectedConfVersion: view.ConfVersion})
				if err == nil && bad.Accepted {
					t.Fatal("anonymous transfer accepted")
				}
				reply, err := nodes[current].status.TransferLeader(ctx, &pb.ClusterTransferRequest{Token: adminToken, ExpectedLeader: current, TargetId: target, ExpectedConfVersion: view.ConfVersion})
				return err == nil && reply.Accepted
			})
			eventually(t, "leadership did not transfer", func() bool { return findLeader() == target })
		}
		transferTo(5)
		transferTo(1)
		// Scale down through committed removal BEFORE stopping the Pods. If an
		// expanded voter is leader, the same API must also trigger failover.
		for _, id := range []uint64{5, 4} {
			current := findLeader()
			runCLI("cluster", "remove", "-server", nodes[current].grpc, "-id", fmt.Sprint(id), "-request-id", fmt.Sprintf("shrink-remove-%d", id))
			eventually(t, "removed expanded voter still ready", func() bool { return health(id, "ready") == 503 })
			stopChild(nodes[id])
		}
		changeBackend(aAddr)
		for id := uint64(1); id <= 3; id++ {
			assertConfig(id, aAddr)
			eventually(t, "scale-down lost real route", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_A") })
		}
		t.Logf("five-process evidence: 3->4->5->4->3, leader crash with learner, live config A/B, voter/full restart, 3/5 available and 2/5 denied; final version=%d backend A=%d B=%d", version, backendA.Load(), backendB.Load())
		return
	}
	id := uint64(4)
	dir := filepath.Join(root, "4")
	os.MkdirAll(dir, 0700)
	nodes[id] = &childNode{dir: dir, config: filepath.Join(dir, "server.yaml"), grpc: unusedAddress(t), peer: unusedAddress(t), tcp: unusedAddress(t)}
	var joinConfig config.ServerConfig
	rawConfig, _ := os.ReadFile(nodes[newLeader].config)
	if err := yaml.Unmarshal(rawConfig, &joinConfig); err != nil {
		t.Fatal(err)
	}
	joinConfig.GRPC.ListenAddr = nodes[4].grpc
	joinConfig.DirectConnect.ListenAddr = nodes[4].tcp
	joinConfig.DirectConnect.CertFile, joinConfig.DirectConnect.KeyFile = clusterCertificate(t, dir)
	joinConfig.Distributed.NodeID = "node-4"
	joinConfig.Distributed.Raft.ID = 4
	joinConfig.Distributed.Raft.Listen = nodes[4].peer
	joinConfig.Distributed.Raft.Join = true
	joinConfig.Distributed.Raft.Peers = map[uint64]string{}
	for member, n := range nodes {
		joinConfig.Distributed.Raft.Peers[member] = n.peer
	}
	rawConfig, _ = yaml.Marshal(joinConfig)
	if err := os.WriteFile(nodes[4].config, rawConfig, 0600); err != nil {
		t.Fatal(err)
	}
	startChild(t, nodes[4])
	runCLI("cluster", "add-learner", "-server", nodes[newLeader].grpc, "-id", "4", "-endpoint", nodes[4].peer, "-request-id", "add-four")
	eventually(t, "learner failed to materialize real policy", func() bool { return health(4, "ready") == 200 })
	ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
	apps, err := nodes[4].client.ListApps(ctx, &pb.ListAppsRequest{Token: adminToken})
	cancel()
	if err != nil || apps.Version != 3 {
		t.Fatalf("learner config/token: %+v %v", apps, err)
	}
	runCLI("cluster", "promote", "-server", nodes[newLeader].grpc, "-id", "4", "-request-id", "promote-four")
	stopChild(nodes[4])
	startChild(t, nodes[4])
	eventually(t, "promoted replica failed after restart", func() bool { return health(4, "ready") == 200 })
	runCLI("cluster", "remove", "-server", nodes[newLeader].grpc, "-id", "4", "-request-id", "remove-four")
	eventually(t, "removed replica continued to be ready", func() bool { return health(4, "ready") == 503 })
	if health(4, "live") != 200 {
		t.Fatal("removed process liveness should survive until orchestrator removes it")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
	memberView, err := nodes[newLeader].status.GetMembership(ctx, &pb.ClusterMembershipRequest{Token: adminToken})
	if err != nil || memberView.ConfVersion == nil {
		cancel()
		t.Fatalf("membership version unavailable: %v", err)
	}
	reused, err := nodes[newLeader].status.ChangeMember(ctx, &pb.ClusterMemberRequest{Token: adminToken, RequestId: "reuse-removed-four", MemberId: 4, Action: "add-learner", Endpoint: nodes[4].peer, ExpectedConfVersion: memberView.ConfVersion})
	cancel()
	if err == nil && reused.Success {
		t.Fatal("retired member ID was reused")
	}
	// Kill the CURRENT leader, not just a follower. The remaining two voters
	// must elect and expose the same committed configuration and credentials.
	stopChild(nodes[newLeader])
	var failoverLeader uint64
	eventually(t, "current-leader crash did not fail over", func() bool {
		for id := uint64(1); id <= 3; id++ {
			if id == newLeader {
				continue
			}
			r := status(id)
			if r != nil && r.Leader != 0 && r.Leader != newLeader {
				failoverLeader = r.Leader
				return true
			}
		}
		return false
	})
	runCLI("register", "-server", nodes[failoverLeader].grpc, "-uuid", "cluster-device", "-os", "linux", "-ip", "127.0.0.1")
	startChild(t, nodes[newLeader])
	for id := uint64(1); id <= 3; id++ {
		eventually(t, "post-failover backend mismatch", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
	}
	// With only one reachable voter, both data-plane admission and management
	// writes fail closed. Healing must recover without rebuilding any database.
	for id := uint64(1); id <= 3; id++ {
		if id != failoverLeader {
			blocked[id].Store(true)
		}
	}
	if health(failoverLeader, "live") != 200 || health(failoverLeader, "ready") != 503 {
		t.Fatal("quorum loss probe semantics")
	}
	if _, ok := request(failoverLeader); ok {
		t.Fatal("single reachable voter admitted request")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
	rejected, err := nodes[failoverLeader].client.UnregisterDevice(ctx, &pb.UnregisterDeviceRequest{Token: adminToken, DeviceUuid: "cluster-device"})
	cancel()
	if err == nil && rejected.Success {
		t.Fatal("single voter acknowledged a security mutation")
	}
	for id := uint64(1); id <= 3; id++ {
		blocked[id].Store(false)
	}
	for id := uint64(1); id <= 3; id++ {
		eventually(t, "quorum restoration lost acknowledged policy", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
	}
	// Stop ALL three original processes and recover exclusively from each Pod's
	// own persisted state, including the address tombstone for removed node four.
	for id := uint64(1); id <= 3; id++ {
		stopChild(nodes[id])
	}
	for id := uint64(1); id <= 3; id++ {
		startChild(t, nodes[id])
	}
	for id := uint64(1); id <= 3; id++ {
		eventually(t, "full restart failed durable recovery", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
	}
	var removedLeader uint64
	eventually(t, "no leader before leader-removal test", func() bool {
		for id := uint64(1); id <= 3; id++ {
			r := status(id)
			if r != nil && r.Leader == id {
				removedLeader = id
				return true
			}
		}
		return false
	})
	// 模拟原 RPC 回包丢失：整个集群重启后，在更高版本上重放旧请求。
	// 历史回执仍为 v3，读取当前状态时不得倒退。
	replayCtx, replayCancel := context.WithTimeout(context.Background(), 5*time.Second)
	client := nodes[removedLeader].client
	beforeReplay, replayErr := client.ListApps(replayCtx, &pb.ListAppsRequest{Token: adminToken})
	if replayErr != nil || beforeReplay.Version < 3 {
		replayCancel()
		t.Fatalf("pre-replay version: %v %v", beforeReplay, replayErr)
	}
	newer, replayErr := client.UpsertApp(replayCtx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: beforeReplay.Version, App: &pb.AppResource{Id: "receipt-probe", Domains: []string{"receipt-probe.test"}, Backends: []string{"127.0.0.1:1"}}})
	if replayErr != nil || !newer.Success || newer.Version <= 3 {
		replayCancel()
		t.Fatalf("could not establish newer policy: %v %v", newer, replayErr)
	}
	historical, replayErr := client.UpsertApp(replayCtx, &pb.UpsertAppRequest{Token: adminToken, ExpectedVersion: 2, App: &pb.AppResource{Id: "app", Domains: []string{"app.test"}, Paths: []string{"/"}, Subnet: "127.0.0.0/8", Backends: []string{bAddr}}})
	if replayErr != nil || !historical.Success || historical.Version != 3 || historical.ConfigSha256 == "" || historical.AppliedAt == 0 {
		replayCancel()
		t.Fatalf("lost historical receipt: %v %v", historical, replayErr)
	}
	after, replayErr := client.ListApps(replayCtx, &pb.ListAppsRequest{Token: adminToken})
	replayCancel()
	if replayErr != nil || after.Version != newer.Version {
		t.Fatalf("historical retry changed config: %v %v", after, replayErr)
	}
	runCLI("cluster", "remove", "-server", nodes[removedLeader].grpc, "-id", fmt.Sprint(removedLeader), "-request-id", "remove-current-leader")
	var remainingLeader uint64
	eventually(t, "remaining processes could not elect after removing leader", func() bool {
		for id := uint64(1); id <= 3; id++ {
			if id == removedLeader {
				continue
			}
			r := status(id)
			if r != nil && r.Leader != 0 && r.Leader != removedLeader {
				remainingLeader = r.Leader
				return true
			}
		}
		return false
	})
	for id := uint64(1); id <= 3; id++ {
		if id == removedLeader {
			continue
		}
		eventually(t, "remaining voter failed real backend after leader removal", func() bool { raw, ok := request(id); return ok && strings.Contains(raw, "BACKEND_B") })
	}
	if remainingLeader == 0 || health(removedLeader, "ready") != 503 {
		t.Fatal("removed leader serving/failover boundary")
	}
	t.Logf("real-process evidence: backend A=%d B=%d; concurrent CAS, partition, revocation, restart, TLS v3, learner/promotion/removal checked", backendA.Load(), backendB.Load())
}

func streamProbe(t *testing.T, addr, target string, manager *dynkey.Manager) bool {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, port, _ := net.SplitHostPort(target)
	p, _ := strconv.Atoi(port)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	mac := hmac.New(sha256.New, manager.DeriveKey("cluster-device", manager.CurrentBucket()))
	mac.Write(nonce)
	auth := make([]byte, 68)
	binary.BigEndian.PutUint16(auth, 32)
	copy(auth[2:], nonce)
	binary.BigEndian.PutUint16(auth[34:], 32)
	copy(auth[36:], mac.Sum(nil))
	uuid := "cluster-device"
	packet := []byte{tcp.Magic0, tcp.Magic1, tcp.VersionV3, byte(len(uuid))}
	packet = append(packet, uuid...)
	packet = append(packet, tcp.AddrIPv4, byte(p>>8), byte(p), 127, 0, 0, 1, tcp.AuthModeDynKey, 0, 0, 0, 1, 0, 0, 0, 0, 0, 68)
	packet = append(packet, auth...)
	send := func(raw []byte) error {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint32(hdr, uint32(len(raw)))
		if _, err := conn.Write(hdr); err != nil {
			return err
		}
		_, err := conn.Write(raw)
		return err
	}
	read := func() (byte, []byte, error) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return 0, nil, err
		}
		n := binary.BigEndian.Uint32(hdr[1:])
		if n > 1<<20 {
			return 0, nil, fmt.Errorf("oversized response")
		}
		data := make([]byte, n)
		_, err := io.ReadFull(conn, data)
		return hdr[0], data, err
	}
	if send(packet) != nil {
		return false
	}
	status, _, err := read()
	if err != nil || status != tcp.StatusOK {
		return false
	}
	if send([]byte("GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")) != nil {
		return false
	}
	var accumulated []byte
	for {
		status, raw, err := read()
		if err != nil || status != tcp.StatusOK {
			return false
		}
		accumulated = append(accumulated, raw...)
		if strings.Contains(string(accumulated), "BACKEND_B") {
			return true
		}
		if len(accumulated) > 1<<20 {
			return false
		}
	}
}
