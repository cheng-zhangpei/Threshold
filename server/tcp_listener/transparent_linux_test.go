package tcplistener

import (
	"Threshold/client/gateway"
	"Threshold/client/intercept/iptables"
	"Threshold/client/transparent"
	"Threshold/controlplane/discovery"
	"Threshold/pkg/proto/pb"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// 只在隔离网络命名空间运行。用测试应用的固定源端口匹配规则，
// 避免同进程内网关向后端发起的连接也被重定向。
func TestTransparentRedirect(t *testing.T) {
	if os.Getenv("THRESHOLD_PROXY_LAB") != "1" {
		t.Skip("requires isolated REDIRECT lab")
	}
	const id = "proxy-test"
	ca, cert, key, clientCert, clientKey := mtlsCertFiles(t, id)
	endpoint := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	defer startListenerWithDeps(t, Config{ListenAddr: endpoint, CertFile: cert, KeyFile: key, CACertFile: ca, MaxPayloadSize: 1024}, nil, nil, Deps{})()
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(ca)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("ca")
	}
	pair, err := tls.LoadX509KeyPair(clientCert, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	manager := gateway.Manager{Source: gateway.Static(netip.MustParseAddrPort(endpoint))}
	admission, err := gateway.NewAdmission(50, 64)
	if err != nil {
		t.Fatal(err)
	}
	var member uint64
	if os.Getenv("THRESHOLD_DISCOVERY_LAB") == "1" {
		member = 1
		tlsPair, e := tls.LoadX509KeyPair(cert, key)
		if e != nil {
			t.Fatal(e)
		}
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		s := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{tlsPair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
		defer s.Stop()
		h := discovery.NewHub()
		pb.RegisterGatewayDiscoveryServer(s, &discovery.Service{Hub: h})
		go s.Serve(l)
		cc, e := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}})))
		if e != nil {
			t.Fatal(e)
		}
		defer cc.Close()
		d := gateway.NewDiscovery(admission)
		manager = gateway.Manager{Discovery: d}
		go d.Run(t.Context(), pb.NewGatewayDiscoveryClient(cc), nil)
		other := fmt.Sprintf("127.0.0.1:%d", freePort(t))
		defer startListenerWithDeps(t, Config{ListenAddr: other, CertFile: cert, KeyFile: key, CACertFile: ca, MaxPayloadSize: 1024}, nil, nil, Deps{})()
		if e = h.Replace([]discovery.Endpoint{{ID: 1, Address: endpoint}, {ID: 2, Address: other}}); e != nil {
			t.Fatal(e)
		}
		// 真实 Listener 与订阅流；注入确定性负载，第二个网关连接更少但流量更高。
		go h.Observe(t.Context(), func(_ context.Context, ep discovery.Endpoint) (*pb.ClusterStatusResponse, error) {
			load := &pb.ListenerLoad{Capacity: 100, Occupied: 40, Active_10S: 40, BandwidthBytesPerSecond: 1000}
			if ep.ID == 2 {
				load.Occupied = 1
				load.Active_10S = 1
				load.BytesPerSecond = 900
			}
			return &pb.ClusterStatusResponse{Enabled: true, Id: ep.ID, Load: load}, nil
		})
		until := time.Now().Add(5 * time.Second)
		for {
			if sample, ok := d.Load(2); ok && sample.BytesPerSecond == 900 {
				break
			}
			if time.Now().After(until) {
				t.Fatal("discovery timeout")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	p := iptables.Proxy{Target: netip.MustParseAddrPort("127.0.0.1:18080"), Client: transparent.Client{UUID: id, Gateways: manager, TLS: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}}}}
	p.Client.Admission = admission
	backend, err := net.Listen("tcp4", p.Target.String())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var hits atomic.Int32
	go func() {
		for {
			c, e := backend.Accept()
			if e != nil {
				return
			}
			hits.Add(1)
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write([]byte("hi"))
			data, _ := io.ReadAll(c)
			c.Write(data)
			c.Close()
		}
	}()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 15001})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for i, name := range []string{"echo", "wrong-uuid", "direct"} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if u := admission.Usage(member); u != (gateway.Usage{}) {
					t.Errorf("leaked reservation: %+v", u)
				}
			}()
			dest := backend.Addr()
			proxy := p
			if i == 1 {
				proxy.Client.UUID = "wrong"
			}
			if i == 2 {
				dest = listener.Addr()
			}
			app, e := net.DialTCP("tcp4", &net.TCPAddr{Port: 19001 + i}, dest.(*net.TCPAddr))
			if e != nil {
				t.Fatal(e)
			}
			defer app.Close()
			app.SetDeadline(time.Now().Add(6 * time.Second))
			listener.SetDeadline(time.Now().Add(time.Second))
			incoming, e := listener.AcceptTCP()
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- proxy.Handle(incoming) }()
			var greeting [2]byte
			_, e = io.ReadFull(app, greeting[:])
			if i != 0 {
				if !errors.Is(e, syscall.ECONNRESET) || <-done == nil {
					t.Fatalf("expected reset, got %v", e)
				}
				return
			}
			if e != nil || string(greeting[:]) != "hi" {
				t.Fatalf("banner: %v", e)
			}
			if u := admission.Usage(member); u != (gateway.Usage{Open: 1}) {
				t.Fatalf("expected established: %+v", u)
			}
			data := bytes.Repeat([]byte("abcd"), 25600)
			if _, e = app.Write(data); e != nil {
				t.Fatal(e)
			}
			if e = app.CloseWrite(); e != nil {
				t.Fatal(e)
			}
			out, e := io.ReadAll(app)
			if e != nil || !bytes.Equal(out, data) {
				t.Fatalf("echo: %d %v", len(out), e)
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
	if hits.Load() != 1 {
		t.Fatalf("backend connections: %d", hits.Load())
	}
}
