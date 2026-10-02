package grpc

import (
	"Threshold/pkg/dynkey"
	"Threshold/pkg/storage"
	"Threshold/pkg/waiter"
	"Threshold/server/admin"
	"Threshold/server/controlplane"
	"Threshold/server/dispatch"
	"Threshold/server/router/router_v1"
	"Threshold/server/router/router_v2"
	"Threshold/server/security"
	"Threshold/server/token"
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"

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
func (s *Server) GracefulStop() {
	s.grpcServer.GracefulStop()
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
