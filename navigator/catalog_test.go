package navigator

import (
	"Threshold/pkg/proto/pb"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const target = "127.0.0.1:18080"

func devicePair(t *testing.T) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}
}

func fixture(t *testing.T, fp string) *Catalog {
	t.Helper()
	c, err := New(Config{Clusters: []Cluster{
		{ID: "near", Region: "east", Zone: "a", Discovery: "near:9443", DiscoveryName: "near", GatewayName: "gw1"},
		{ID: "far", Region: "west", Zone: "b", Discovery: "far:9443", DiscoveryName: "far", GatewayName: "gw2"},
	}, Grants: []Grant{{Fingerprint: fp, Region: "east", Zone: "a", Target: target, Clusters: []string{"near", "far"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func snapshot(now time.Time, used uint64) *pb.GatewaySnapshot {
	return &pb.GatewaySnapshot{Epoch: "e", Version: 1, Endpoints: []*pb.GatewayEndpoint{{MemberId: 1, Address: "gw:8443", Load: &pb.GatewayLoad{SampledUnixMs: now.UnixMilli(), Capacity: 100, Occupied: used, BandwidthBytesPerSecond: 1000, BytesPerSecond: 100}}}}
}

func TestSelection(t *testing.T) {
	fp := strings.Repeat("a", 64)
	c := fixture(t, fp)
	now := time.Now()
	put := func(id string, s *pb.GatewaySnapshot) {
		t.Helper()
		if err := c.accept(id, s, now); err != nil {
			t.Fatal(err)
		}
	}
	want := func(id string) {
		t.Helper()
		got, ok := c.choose(fp, target, now)
		if got.ID != id || ok != (id != "") {
			t.Fatalf("got %v want %s", got, id)
		}
	}
	want("")
	put("near", snapshot(now, 60))
	put("far", snapshot(now, 10))
	want("near")
	if _, ok := c.choose(fp, "other", now); ok {
		t.Fatal("target bypass")
	}
	put("near", snapshot(now, 91))
	want("far")
	s := snapshot(now, 2)
	s.Endpoints[0].Load.BytesPerSecond = 950
	put("near", s)
	want("far")
	put("near", snapshot(now.Add(-16*time.Second), 1))
	want("far")
	put("near", &pb.GatewaySnapshot{Epoch: "e", Version: 2})
	if c.accept("near", snapshot(now, 0), now) == nil {
		t.Fatal("regression")
	}
	want("far")
	put("far", snapshot(now, 100))
	want("")
	now = now.Add(time.Minute)
	want("")
}

func TestCapacityWeighted(t *testing.T) {
	now := time.Now()
	s := snapshot(now, 50)
	s.Endpoints = append(s.Endpoints, &pb.GatewayEndpoint{MemberId: 2, Address: "b:8443", Load: &pb.GatewayLoad{Capacity: 900, Occupied: 150, SampledUnixMs: now.UnixMilli()}})
	r := summarize(Cluster{}, sample{snap: s, at: now}, now)
	if r.Coverage != 1 || *r.Pressure != 0.2 || r.Capacity != 1000 {
		t.Fatal(r)
	}
	r = summarize(Cluster{}, sample{snap: s, at: now}, now.Add(15*time.Second))
	if r.Coverage != 0 || r.Pressure != nil {
		t.Fatal("heartbeat extended load")
	}
}

type source struct {
	pb.UnimplementedGatewayDiscoveryServer
	changes chan *pb.GatewaySnapshot
}

func (s source) Watch(_ *pb.WatchGatewaysRequest, stream grpc.ServerStreamingServer[pb.GatewaySnapshot]) error {
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case v := <-s.changes:
			if err := stream.Send(v); err != nil {
				return err
			}
		}
	}
}

func TestWatchAndAssignmentTLS(t *testing.T) {
	// 复用测试服务器生成的内存证书作为服务端；另签发有 clientAuth 的设备证书。
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	defer srv.Close()
	serverPair := srv.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	device := devicePair(t)
	pool.AddCert(device.Leaf)
	fp := fmt.Sprintf("%x", sha256.Sum256(device.Leaf.Raw))
	c := fixture(t, fp)
	serverTLS := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{serverPair}, MinVersion: tls.VersionTLS12}
	clientTLS := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{device}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	src := source{changes: make(chan *pb.GatewaySnapshot, 2)}
	pb.RegisterGatewayDiscoveryServer(grpcServer, src)
	go grpcServer.Serve(ln)
	defer grpcServer.Stop()
	c.cfg.Clusters = c.cfg.Clusters[:1]
	c.cfg.Clusters[0].WatchAddress = ln.Addr().String()
	c.cfg.Clusters[0].DiscoveryName = "127.0.0.1"
	if err = c.Start(t.Context(), clientTLS); err != nil {
		t.Fatal(err)
	}
	src.changes <- snapshot(time.Now(), 42)
	wait := func(n int) {
		t.Helper()
		until := time.Now().Add(5 * time.Second)
		for time.Now().Before(until) {
			if len(c.Reports(time.Now())[0].Nodes) == n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("Watch timeout")
	}
	wait(1)
	api := httptest.NewUnstartedServer(c.Handler(nil))
	api.TLS = serverTLS.Clone()
	api.StartTLS()
	defer api.Close()
	a, err := Resolve(t.Context(), api.Listener.Addr().String(), target, clientTLS)
	if err != nil || a.ID != "near" {
		t.Fatal(a, err)
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}}
	defer hc.CloseIdleConnections()
	get := func(code int) {
		res, e := hc.Get(api.URL + "/api/monitor")
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != code {
			t.Fatal(res.Status)
		}
		if code == 200 {
			var data struct{ Clusters []Report }
			if json.NewDecoder(res.Body).Decode(&data) != nil || len(data.Clusters) != 1 || data.Clusters[0].Occupied != 42 {
				t.Fatal(data)
			}
		}
	}
	get(403)
	if _, err = Resolve(t.Context(), api.Listener.Addr().String(), "127.0.0.1:1", clientTLS); err != ErrDenied {
		t.Fatalf("expected explicit denial, got %v", err)
	}
	c.cfg.Admins = []string{fp}
	get(200)
	src.changes <- &pb.GatewaySnapshot{Epoch: "e", Version: 2}
	wait(0)
	if _, err = Resolve(t.Context(), api.Listener.Addr().String(), target, clientTLS); err == nil {
		t.Fatal("withdrawal ignored")
	}
}
