package consensus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	pb "go.etcd.io/raft/v3/raftpb"
)

func hostAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func hostTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-peer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, RootCAs: pool}
}

// Real sockets and verified TLS exercise the production transport, not the
// deterministic fault harness. No InsecureSkipVerify is used here.
func TestHostVerifiedTLSQuorumAndAuthentication(t *testing.T) {
	serverTLS, clientTLS := hostTLS(t)
	peers := map[uint64]string{1: hostAddress(t), 2: hostAddress(t), 3: hostAddress(t)}
	groups := map[uint64]*Group{}
	hosts := map[uint64]*Host{}
	secret := "host-test-secret-at-least-thirty-two-bytes"
	root := t.TempDir()
	for id := uint64(1); id <= 3; id++ {
		g, err := Open(Config{ID: id, GroupID: "tls", Path: filepath.Join(root, fmt.Sprint(id)+".db"), Peers: []uint64{1, 2, 3}, SnapshotEvery: 4})
		if err != nil {
			t.Fatal(err)
		}
		groups[id] = g
		h, err := StartHost(g, HostConfig{Listen: peers[id], HealthListen: hostAddress(t), Peers: peers, Secret: secret, GroupID: "tls", Tick: 20 * time.Millisecond, ServerTLS: serverTLS.Clone(), ClientTLS: clientTLS.Clone()})
		if err != nil {
			g.Close()
			t.Fatal(err)
		}
		hosts[id] = h
		t.Cleanup(func() { h.Close(); g.Close() })
	}
	var leader uint64
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		for id, g := range groups {
			s, _ := g.Status()
			if s.Lead == id {
				leader = id
			}
		}
		if leader != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if leader == 0 {
		t.Fatal("TLS quorum did not elect")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r, err := groups[leader].Propose(ctx, command("tls-write", "device", 0)); err != nil || r.Code != "ok" {
		t.Fatal(r, err)
	}
	for id, h := range hosts {
		index, err := h.Barrier(ctx)
		if err != nil || index == 0 {
			t.Fatalf("barrier node%d: %d %v", id, index, err)
		}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS.Clone()}, Timeout: time.Second}
	defer client.CloseIdleConnections()
	post := func(token, group string, raw []byte) int {
		r, _ := http.NewRequest("POST", "https://"+peers[1]+"/raft", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Threshold-Group", group)
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	if post("wrong", "tls", nil) != 401 || post(secret, "other", nil) != 401 {
		t.Fatal("transport auth accepted incorrect credential/group")
	}
	for i := 0; i < cap(hosts[1].incoming); i++ {
		hosts[1].incoming <- struct{}{}
	}
	busyCode := post(secret, "tls", nil)
	for i := 0; i < cap(hosts[1].incoming); i++ {
		<-hosts[1].incoming
	}
	if busyCode != 503 {
		t.Fatal("peer body budget was not bounded", busyCode)
	}
	for _, m := range []pb.Message{{Type: pb.MsgBeat, From: 2, To: 1}, {Type: pb.MsgProp, From: 2, To: 1}, {Type: pb.MsgHeartbeat, From: 99, To: 1}, {Type: pb.MsgHeartbeat, From: 2, To: 3}} {
		raw, _ := m.Marshal()
		if post(secret, "tls", raw) != 403 {
			t.Fatal("invalid peer/message accepted", m)
		}
	}
	withoutCert := clientTLS.Clone()
	withoutCert.Certificates = nil
	unauthorized := &http.Client{Transport: &http.Transport{TLSClientConfig: withoutCert}, Timeout: time.Second}
	defer unauthorized.CloseIdleConnections()
	if response, err := unauthorized.Get("https://" + peers[1] + "/health/live"); err == nil {
		response.Body.Close()
		t.Fatal("peer port accepted missing client certificate")
	}
	// Plain HTTP probe endpoint is separate and cannot route peer messages.
	probe := &http.Client{Timeout: time.Second}
	response, err := probe.Get("http://" + hosts[1].cfg.HealthListen + "/health/live")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("probe liveness")
	}
	response, err = probe.Post("http://"+hosts[1].cfg.HealthListen+"/raft", "application/octet-stream", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 404 {
		t.Fatal("probe exposed Raft")
	}
	// Transfer a real checkpoint over verified TLS after a peer falls behind
	// the compacted prefix, then recover its own database once more.
	lagging := uint64(1)
	if leader == lagging {
		lagging = 2
	}
	old := groups[lagging]
	cfg, hc := old.cfg, hosts[lagging].cfg
	hosts[lagging].Close()
	old.Close()
	for i := 1; i <= 12; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		_, err := groups[leader].Propose(ctx, command(fmt.Sprintf("tls-catchup-%d", i), "device", uint64(i)))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	fresh, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	host, err := StartHost(fresh, hc)
	if err != nil {
		fresh.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { host.Close(); fresh.Close() })
	deadline = time.Now().Add(8 * time.Second)
	for {
		r, err := fresh.LocalResource("fingerprint", "device")
		if err != nil {
			t.Fatal(err)
		}
		if r.Version == 13 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("TLS snapshot catchup stalled", r)
		}
		time.Sleep(20 * time.Millisecond)
	}
	snapshot, _ := fresh.memory.Snapshot()
	if snapshot.Metadata.Index < 12 {
		t.Fatal("lagging peer did not install a transport checkpoint", snapshot.Metadata.Index)
	}
}

func TestHostRejectsUnsafeConfiguration(t *testing.T) {
	g, err := Open(Config{ID: 1, GroupID: "validation", Path: filepath.Join(t.TempDir(), "raft.db"), Peers: []uint64{1}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	base := HostConfig{Listen: hostAddress(t), Peers: map[uint64]string{1: hostAddress(t)}, Secret: "test-secret-at-least-thirty-two-bytes", GroupID: "validation", Tick: 20 * time.Millisecond}
	secureServer, secureClient := hostTLS(t)
	for _, kind := range []string{"tls-required", "short-secret", "wrong-group", "public-plaintext", "half-tls", "weak-tls", "insecure-tls", "peer-timeout"} {
		t.Run(kind, func(t *testing.T) {
			cfg := base
			switch kind {
			case "short-secret":
				cfg.Secret = "short"
			case "wrong-group":
				cfg.GroupID = "wrong"
			case "public-plaintext":
				cfg.AllowLoopbackPlaintext = true
				cfg.Listen = "0.0.0.0:9999"
			case "half-tls":
				cfg.ServerTLS = &tls.Config{}
			case "weak-tls":
				cfg.ServerTLS, cfg.ClientTLS = secureServer.Clone(), secureClient.Clone()
				cfg.ServerTLS.MinVersion = tls.VersionTLS11
			case "insecure-tls":
				cfg.ServerTLS, cfg.ClientTLS = secureServer.Clone(), secureClient.Clone()
				cfg.ClientTLS.InsecureSkipVerify = true
			case "peer-timeout":
				cfg.PeerTimeout = time.Millisecond
			}
			if h, err := StartHost(g, cfg); err == nil {
				h.Close()
				t.Fatal("unsafe config accepted")
			}
		})
	}
}
