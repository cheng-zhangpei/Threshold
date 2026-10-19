package semanticpipeline

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"Threshold/pkg/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"gopkg.in/yaml.v3"
)

type infoService struct {
	pb.UnimplementedAgentSemanticPluginServer
	info *pb.SemanticInfoReply
}

func (s *infoService) GetInfo(context.Context, *pb.SemanticInfoRequest) (*pb.SemanticInfoReply, error) {
	return s.info, nil
}
func TestHandshakeContract(t *testing.T) {
	for _, info := range []*pb.SemanticInfoReply{
		{Name: "test", Version: "1", ApiVersion: APIVersion, Ready: false},
		{Name: "test", Version: "1", ApiVersion: "wrong", Ready: true},
		{Name: "test", Version: "1", ApiVersion: APIVersion, Ready: true, Capabilities: []string{"analyze"}},
	} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		g := grpc.NewServer()
		pb.RegisterAgentSemanticPluginServer(g, &infoService{info: info})
		go g.Serve(l)
		m, err := NewManager(testConfig(l.Addr().String()))
		g.Stop()
		if err == nil {
			m.Close()
			t.Fatal("bad handshake activated")
		}
	}
}
func TestFindingLimits(t *testing.T) {
	for _, f := range []*pb.SemanticFinding{{Code: "unsafe\ncode"}, {Severity: "unsafe severity"}, {Description: string(make([]byte, 1025))}} {
		if validateFindings([]*pb.SemanticFinding{f}) == nil {
			t.Fatal("unsafe finding accepted")
		}
	}
	if validateFindings(make([]*pb.SemanticFinding, 257)) == nil {
		t.Fatal("too many findings accepted")
	}
	if err := validateFindings([]*pb.SemanticFinding{{Code: "text.rule:1", Severity: "warning"}}); err != nil {
		t.Fatal(err)
	}
}

func TestConfigRoundTrip(t *testing.T) {
	cfg := testConfig("127.0.0.1:1234")
	for _, format := range []string{"json", "yaml"} {
		var data []byte
		var err error
		var back Config
		if format == "json" {
			data, err = json.Marshal(cfg)
		} else {
			data, err = yaml.Marshal(cfg)
		}
		if err != nil {
			t.Fatal(err)
		}
		if format == "json" {
			err = json.Unmarshal(data, &back)
		} else {
			err = yaml.Unmarshal(data, &back)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err = ValidateConfig(back); err != nil {
			t.Fatal(err)
		}
		if string(back.Plugins[0].ConfigJSON) != string(cfg.Plugins[0].ConfigJSON) {
			t.Fatal("config changed during round trip")
		}
	}
	var spec Spec
	if err := yaml.Unmarshal([]byte("name: test\nconfig_json: '{\"mode\":\"strict\"}'\n"), &spec); err != nil {
		t.Fatal(err)
	}
	if string(spec.ConfigJSON) != `{"mode":"strict"}` {
		t.Fatal("JSON string not decoded")
	}
	if err := yaml.Unmarshal([]byte("name: test\nconfig_json:\n  mode: strict\n"), &spec); err != nil {
		t.Fatal(err)
	}
	if string(spec.ConfigJSON) != `{"mode":"strict"}` {
		t.Fatal("YAML object not decoded")
	}
}

func TestTLSHandshakeAndIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "semantic.test"}, DNSNames: []string{"semantic.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})))
	pb.RegisterAgentSemanticPluginServer(g, &testService{})
	go g.Serve(l)
	defer g.Stop()
	cfg := testConfig(l.Addr().String())
	cfg.Plugins[0].Transport = "tls"
	cfg.Plugins[0].TLS = TLSConfig{CAFile: caFile, ServerName: "semantic.test"}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("valid TLS rejected: %v", err)
	}
	m.Close()
	cfg.Plugins[0].TLS.ServerName = "wrong.test"
	cfg.Plugins[0].TimeoutMS = 120
	if m, err := NewManager(cfg); err == nil {
		m.Close()
		t.Fatal("wrong TLS identity accepted")
	}
}

func TestConfigLimits(t *testing.T) {
	cfg := testConfig("127.0.0.1:1234")
	cfg.Plugins[0].TimeoutMS = 120001
	if ValidateConfig(cfg) == nil {
		t.Fatal("excessive timeout accepted")
	}
	cfg = testConfig("127.0.0.1:1234")
	cfg.Plugins[0].MaxConcurrency = 1025
	if ValidateConfig(cfg) == nil {
		t.Fatal("excessive concurrency accepted")
	}
	cfg = testConfig("127.0.0.1:1234")
	cfg.Profiles[0].Validate = nil
	if ValidateConfig(cfg) == nil {
		t.Fatal("profile without validator accepted")
	}
	cfg = testConfig("127.0.0.1:1234")
	cfg.Profiles[0].Analyze = make([]string, 65)
	if ValidateConfig(cfg) == nil {
		t.Fatal("excessive stage accepted")
	}
}
