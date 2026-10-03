package grpc

import (
	"Threshold/pkg/dynkey"
	"Threshold/pkg/storage"
	"Threshold/pkg/waiter"
	"Threshold/server/admin"
	"Threshold/server/consensus"
	"Threshold/server/controlplane"
	"Threshold/server/dispatch"
	"Threshold/server/node"
	"Threshold/server/router/router_v1"
	"Threshold/server/router/router_v2"
	"Threshold/server/security"
	"Threshold/server/token"
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"Threshold/pkg/config"
	pb "Threshold/pkg/proto/pb"
	"Threshold/pkg/reload"
	"Threshold/server/alert"
	"Threshold/server/decision"
	"Threshold/server/fingerprint"
	"Threshold/server/output"
	"Threshold/server/portrait"
)

type Server struct {
	grpcServer *grpc.Server
	listener   net.Listener
	handler    *Handler
	limiter    *TokenBucket
	dynamicKey *dynkey.Manager
}

func New(
	cfg *config.ServerConfig,
	fpTree *fingerprint.Tree,
	engine decision.Evaluator,
	r *router_v1.Router,
	r2 *router_v2.Router,
	outputBuf *output.OutputBuffer,
	alertQueue *alert.AlertQueue,
	portraitStore *portrait.Store,
	waiter *waiter.Waiter,
	dm *dispatch.DispatchManager,
	db *storage.BoltStore,
	grpcCreds credentials.TransportCredentials,
	rt security.Runtime,
	cfgPath string,
	reloader *reload.GlobalReloader,
) (*Server, error) {
	var opts []grpc.ServerOption

	limiter := NewTokenBucket(float64(cfg.GRPC.RateLimit), cfg.GRPC.BucketSize)
	opts = append(opts,
		grpc.UnaryInterceptor(UnaryServerInterceptor(limiter)),
		grpc.StreamInterceptor(StreamServerInterceptor(limiter)),
	)

	// TLS credentials are assembled by main: dynamic-key mode supplies
	// server-authenticated TLS; the compatibility path supplies mTLS.
	if grpcCreds != nil {
		opts = append(opts, grpc.Creds(grpcCreds))
	}

	grpcServer := grpc.NewServer(opts...)

	adminStore, err := admin.NewStore(db)
	if err != nil {
		log.Fatalf("init admin store: %v", err)
	}

	tokenStore, err := token.NewStore(db, "")
	if err != nil {
		log.Fatalf("init token store: %v", err)
	}

	if !adminStore.HasAdmin() {
		passcode, err := admin.GeneratePasscode("./data")
		if err != nil {
			log.Fatalf("generate passcode: %v", err)
		}
		log.Println("========================================")
		log.Println("  Admin not initialized.")
		log.Printf("  One-time passcode: %s\n", passcode)
		log.Println("  Run: adminctl init -passcode <code> -user admin -pass <password>")
		log.Println("========================================")
	} else {
		log.Println("Admin already initialized.")
	}

	handler := NewHandler(fpTree, engine, r, r2, outputBuf, alertQueue, portraitStore, waiter, dm, adminStore, tokenStore, rt, cfgPath, reloader)
	var dynamicKey *dynkey.Manager
	if cfg.GRPC.DynamicKey.Enabled {
		dynamicKey, err = dynkey.NewManager(dynkey.Config{
			Enabled:          true,
			RotationSeconds:  cfg.GRPC.DynamicKey.RotationSeconds,
			ToleranceBuckets: cfg.GRPC.DynamicKey.ToleranceBuckets,
			MasterSecretEnv:  cfg.GRPC.DynamicKey.MasterSecretEnv,
		})
		if err != nil {
			return nil, fmt.Errorf("grpc dynamic key: %w", err)
		}
		handler.SetDynamicKeyManager(dynamicKey)
		log.Printf("[grpc] dynamic-key client authentication enabled: rotation=%ds tolerance=%d",
			dynamicKey.RotationSeconds(), dynamicKey.ToleranceBuckets())
	}
	if rt != nil {
		versionedStore, err := storage.NewLocalVersionedStore(db)
		if err != nil {
			return nil, fmt.Errorf("control plane store: %w", err)
		}
		runtimeConfig, err := controlplane.NewRuntimeConfigManager(context.Background(), versionedStore, rt, cfg.SecurityRuntime)
		if err != nil {
			return nil, fmt.Errorf("runtime control plane: %w", err)
		}
		handler.SetRuntimeConfigManager(runtimeConfig)
		state := runtimeConfig.Snapshot()
		log.Printf("[control_plane] runtime config ready: version=%d sha256=%s", state.Version, state.SHA256)
	}
	pb.RegisterSecurityProxyServer(grpcServer, handler)
	pb.RegisterPortraitControlServer(grpcServer, &portraitControl{handler: handler})
	pb.RegisterClusterControlServer(grpcServer, &clusterControl{handler: handler})

	listener, err := net.Listen("tcp", cfg.GRPC.ListenAddr)
	if err != nil {
		if dynamicKey != nil {
			dynamicKey.Stop()
		}
		log.Printf("failed to listen: %v", err)
		return nil, fmt.Errorf("listen: %w", err)
	}

	return &Server{grpcServer: grpcServer, listener: listener, handler: handler, limiter: limiter, dynamicKey: dynamicKey}, nil
}

func (s *Server) Start() error { return s.grpcServer.Serve(s.listener) }
func (s *Server) SetPortraitAnalyzer(analyzer *decision.AsyncAnalyzer) {
	s.handler.SetPortraitAnalyzer(analyzer)
}

// EnableCluster runs before Serve. It does not import an unrelated local DB
// into an empty Raft group: migration needs an explicit, reviewed procedure.
func (s *Server) EnableCluster(group *consensus.Group, host *consensus.Host) (*controlplane.Cluster, error) {
	h := s.handler
	if h.runtimeConfig == nil {
		return nil, fmt.Errorf("cluster requires security_runtime")
	}
	adminFact, err := group.LocalResource("admin", "primary")
	if err != nil {
		return nil, err
	}
	if adminFact.Version == 0 && h.AdminStore.HasAdmin() {
		return nil, fmt.Errorf("existing local admin requires explicit cluster migration")
	}
	_, resources, err := group.LocalSnapshot()
	if err != nil {
		return nil, err
	}
	if len(resources["fingerprint"]) == 0 && len(h.fpTree.ListDevices(0)) > 0 {
		return nil, fmt.Errorf("existing local fingerprints require explicit cluster migration")
	}
	if h.controlNode == nil {
		return nil, fmt.Errorf("cluster must attach its Node control plane first")
	}
	c := controlplane.StartCluster(group, host, h.runtimeConfig, h.fpTree, h.AdminStore, h.TokenStore, h.controlNode.MutateControl)
	h.cluster = c
	gate, ok := h.runtime.(interface{ SetPolicyGate(func(string) error) })
	if !ok {
		c.Close()
		return nil, fmt.Errorf("runtime cannot install cluster gate")
	}
	gate.SetPolicyGate(c.Gate)
	return c, nil
}
func (s *Server) SetControlNode(n *node.Node) { s.handler.controlNode = n }

func (s *Server) GracefulStop() {
	s.gracefulStopWithin(5 * time.Second)
}

func (s *Server) gracefulStopWithin(timeout time.Duration) {
	// Long-lived ProxyStream RPCs must not indefinitely hold a Pod in Terminating.
	done := make(chan struct{})
	go func() { s.grpcServer.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		log.Printf("[grpc] graceful drain timed out; forcing stream shutdown")
		// This library version can hold its internal mutex while GracefulStop
		// waits for handlers. Stop itself can then block acquiring that mutex.
		// Issue the force-stop asynchronously; neither shutdown goroutine may
		// turn an uncooperative handler into an unbounded caller wait.
		go s.grpcServer.Stop()
	}
	if s.dynamicKey != nil {
		s.dynamicKey.Stop()
	}
}

func loadTLSCredentials(cfg config.TLSConfig) (credentials.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		log.Printf("Failed to load TLS certificates: %v", err)
		return nil, fmt.Errorf("load certs: %w", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if cfg.RequireClientAuth {
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return credentials.NewTLS(tlsCfg), nil
}
