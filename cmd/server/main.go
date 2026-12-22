package main

import (
	"Threshold/pkg/dynkey"
	"Threshold/pkg/pki"
	"Threshold/pkg/reload"
	"Threshold/pkg/sharding"
	"Threshold/pkg/waiter"
	servernode "Threshold/server/node"
	"Threshold/server/region"
	"Threshold/server/router/router_v1"
	"Threshold/server/router/router_v2"
	"Threshold/server/security"
	tcplistener "Threshold/server/tcp_listener"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"Threshold/pkg/config"
	"Threshold/pkg/storage"
	"Threshold/pkg/types"
	"Threshold/server/alert"
	"Threshold/server/decision"
	decisionv2 "Threshold/server/decision/v2"
	"Threshold/server/dispatch"
	"Threshold/server/fingerprint"
	servergrpc "Threshold/server/grpc"
	"Threshold/server/output"
	"Threshold/server/portrait"

	"google.golang.org/grpc/credentials"
)

func main() {
	var cfgPath string
	flag.StringVar(&cfgPath, "config", "./config/server.yaml", "path to client config file")
	flag.Parse()

	cfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load configs: %v\n", err)
		os.Exit(1)
	}
	PrintServerConfig(cfg)
	if err := os.MkdirAll("./log", 0755); err != nil {
		log.Fatal(err)
	}
	file, err := os.OpenFile("./log/server.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Fatal(err)
	}
	log.SetOutput(io.MultiWriter(os.Stdout, file))
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)

	// --- 存储层 ---
	store, err := storage.NewBoltStore(cfg.Fingerprint.DBPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()

	wal, err := storage.NewWAL(cfg.WALDir)
	if err != nil {
		panic("the wal dir is invalid")
	}
	wal.StartFlusher(store, 5*time.Second)

	// --- 指纹匹配引擎 ---
	fpTree, err := fingerprint.NewTree(store, wal, cfg.Fingerprint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fingerprint tree: %v\n", err)
		os.Exit(1)
	}
	waiterInstance := waiter.NewWaiter(30 * time.Second)

	log.Printf("fingerprint tree is loaded\n%s", fpTree.Print())
	outputBuf := output.NewOutputBufferWithConfig(
		cfg.Output.MaxSize,
		cfg.Output.SenderWorkers,
		cfg.Output.SenderQueueSize,
		cfg.Output.SenderEnable,
		waiterInstance,
	)
	defer outputBuf.Stop()

	// --- 用户画像 + 决策引擎 ---
	var ps *portrait.Store
	if cfg.Portrait.Enable {
		ps = portrait.NewStoreWithHistoryLimit(store, cfg.Portrait.HistoryLimit)
	}
	var engine decision.Evaluator
	if cfg.Portrait.Enable {
		switch cfg.Portrait.Engine {
		case "legacy":
			engine = decision.NewEngine(ps)
		case "v2":
			engine = decisionv2.NewEngine(cfg.Portrait.Algorithm, ps)
		default:
			log.Fatalf("unsupported portrait engine %q", cfg.Portrait.Engine)
		}
		log.Printf("portrait decision engine initialized: engine=%s history_limit=%d", cfg.Portrait.Engine, cfg.Portrait.HistoryLimit)
	}

	// --- 告警队列 ---
	alertQueue := alert.NewAlertQueue()
	var portraitAnalyzer *decision.AsyncAnalyzer
	if engine != nil {
		portraitAnalyzer, err = decision.NewAsyncAnalyzerWithConfig(engine, ps, alertQueue, decision.AnalyzerConfig{
			QueueSize: cfg.Portrait.QueueSize, Window: time.Duration(cfg.Portrait.WindowSeconds) * time.Second,
			BlockTTL: time.Duration(cfg.Portrait.BlockTTLSeconds) * time.Second, MaxSubjects: cfg.Portrait.MaxSubjects, MaxWindowEvents: cfg.Portrait.MaxWindowEvents,
		})
		if err != nil {
			log.Fatalf("portrait analyzer: %v", err)
		}
		defer portraitAnalyzer.Stop()
		log.Printf("portrait analyzer started: mode=async queue_size=%d", cfg.Portrait.QueueSize)
	}

	// --- DispatchManager ---
	policy := dispatch.PolicyFromConfig(types.PoolPolicy{
		MinWorkers:             cfg.Dispatch.MinWorkers,
		MaxWorkers:             cfg.Dispatch.MaxWorkers,
		ScaleUpThreshold:       cfg.Dispatch.ScaleUpThreshold,
		ScaleUpStep:            cfg.Dispatch.ScaleUpStep,
		MaxQueueSize:           cfg.Dispatch.MaxQueueSize,
		IdleTimeoutSec:         cfg.Dispatch.IdleTimeoutSec,
		HealthCheckIntervalSec: cfg.Dispatch.HealthCheckIntervalSec,
	})
	var dm *dispatch.DispatchManager
	if cfg.Dispatch.Enabled {
		dm = dispatch.NewDispatchManager(dispatch.DispatcherConfig{
			Policy: policy,
			Store:  store,
			DecisionFn: func(*types.ConnectionContext, []*types.ConnectionSummary, types.RiskLevel) *types.Decision {
				return &types.Decision{Action: types.ALLOW, Reason: "portrait analysis is asynchronous", RuleID: "ASYNC_PORTRAIT"}
			},
		}, outputBuf, alertQueue)
		defer dm.Shutdown()
	}

	// --- Router ---
	riskTable := router_v1.NewOperationRiskTable()
	var r *router_v1.Router
	var r2 *router_v2.Router
	if cfg.Router.Enabled {
		r = router_v1.NewRouter(riskTable, outputBuf, dm, cfg.Router.Consumers, cfg.Router.QueueSize)
		defer r.Shutdown()
		if cfg.Router.R2Config != "" {
			r2, err = router_v2.NewRouterFromFile(
				cfg.Router.R2Config,
				outputBuf,
				dm,
				3,
				4096,
			)
			defer r2.Shutdown()
		}
		if err != nil {
			log.Fatalf("init router_v2: %v", err)
		}
		log.Printf("router started: %d consumers, queue size %d\n", cfg.Router.Consumers, cfg.Router.QueueSize)
	}

	// ============================================================
	// Dynamic-key mode uses one-way TLS plus a connection-bound HMAC in
	// EstablishConnection. Legacy mTLS remains the safe compatibility path when
	// dynamic-key authentication is not explicitly enabled.
	// ============================================================
	serverCertPath := "./data/certs/server.crt"
	serverKeyPath := "./data/certs/server.key"
	caCertPath := "./data/ca/ca.crt"
	var grpcCreds credentials.TransportCredentials
	if _, err := os.Stat(serverCertPath); err == nil {
		clientCA := caCertPath
		if cfg.GRPC.DynamicKey.Enabled {
			clientCA = ""
		}
		tlsCfg, err := pki.ServerTLSConfig(serverCertPath, serverKeyPath, clientCA)
		if err != nil {
			log.Fatalf("server TLS config: %v", err)
		}
		grpcCreds = credentials.NewTLS(tlsCfg)
		if cfg.GRPC.DynamicKey.Enabled {
			log.Println("gRPC server: server-authenticated TLS + dynamic-key client authentication enabled")
		} else {
			log.Println("gRPC server: legacy mTLS enabled (set grpc.dynamic_key.enabled=true to migrate)")
		}
	} else {
		log.Println("gRPC server: no TLS (dev mode)")
	}

	// Security Runtime 是 Node 级共享资源。先于 Node 创建，随后把所有权交给
	// Node，避免每个 Region 分别创建 Router、Adapter 和连接池。
	var secRuntime security.Runtime
	if cfg.SecurityRuntime.Enabled {
		rt, rtErr := security.NewRuntime(cfg.SecurityRuntime.ToSecurityRuntimeConfig())
		if rtErr != nil {
			log.Fatalf("security runtime: %v", rtErr)
		}
		secRuntime = rt
		log.Println("[security_runtime] initialized: enabled=true")
		// Sidecar Pipeline owns the deployment-facing binding for every external
		// Runtime: endpoint, transport, timeout and fail-closed policy. Logging
		// below reports registration only; RuntimePlugin activation performs the
		// stronger startup readiness gate through gRPC GetInfo/Configure/GetStatus.
		if aware, ok := rt.(security.SidecarAware); ok {
			for _, registered := range aware.Sidecars() {
				log.Printf("[security_runtime] sidecar registered: name=%s type=%s stage=%s enabled=%t fail_closed=%t endpoint=%s timeout_ms=%d",
					registered.Name, registered.Type, registered.Stage, registered.Enabled,
					registered.FailClosed, registered.Endpoint, registered.TimeoutMS)
			}
		}

		if aware, ok := rt.(security.RuntimePluginAware); ok {
			for _, plugin := range aware.RuntimePlugins() {
				log.Printf("[security_runtime] runtime plugin ready: name=%s sidecar=%s kind=%s endpoint=%s generation=%s config_sha256=%s commit_mode=%s scope_app=%s scope_path=%s",
					plugin.Name, plugin.Sidecar, plugin.Kind, plugin.Endpoint, plugin.Generation, plugin.ConfigSHA256,
					plugin.CommitMode, plugin.ScopeAppID, plugin.ScopePathPrefix)
			}
		}
	}

	// 单 Region 兼容装配仍复用原 fingerprint.Tree 和 Bolt/WAL，只在其上增加
	// Resolver（将目录树中设备的uuid映射为region的route key） → Region → Node 边界，为将来替换 RaftRegion 固化调用方向。
	resolver := sharding.NewSingleRegionResolver()
	localRegion, err := region.NewLocalRegion(resolver.Descriptor(), fpTree)
	if err != nil {
		log.Fatalf("local region: %v", err)
	}
	nodeID := cfg.Distributed.NodeID
	if nodeID == "" {
		// 非分布式模式不要求用户配置持久 NodeID；本地稳定占位值只用于日志
		// 和错误上下文，不参与任何集群成员关系。
		nodeID = "local-node"
	}
	clusterGroup, clusterHost, err := startConsensus(cfg)
	if err != nil {
		log.Fatalf("[raft] start: %v", err)
	}
	thresholdNode, err := servernode.New(
		servernode.Config{NodeID: nodeID, ControlPlane: clusterGroup},
		resolver,
		[]region.Store{localRegion},
		secRuntime,
	)
	if err != nil {
		log.Fatalf("node: %v", err)
	}
	// Node 是共享 SR 的唯一生命周期所有者，必须晚于 Listener/gRPC 停止释放。
	defer thresholdNode.Close()
	if clusterHost != nil {
		defer clusterHost.Close()
	}
	log.Printf("[node] initialized: node_id=%s region=%d slots=[%d,%d) epoch=%d distributed=%v",
		thresholdNode.ID(), resolver.Descriptor().RegionID, resolver.Descriptor().StartSlot,
		resolver.Descriptor().EndSlot, resolver.Descriptor().Epoch, cfg.Distributed.Enabled)

	// --- Global Reloader ---
	// reloader 是热加载的统一调度器， 他的作用是将我们所有的热加载统一到一个组件里面去
	reloader := reload.NewGlobalReloader(cfgPath)

	grpcServer, err := servergrpc.New(cfg, fpTree, engine, r, r2, outputBuf, alertQueue, ps, waiterInstance, dm, store, grpcCreds, thresholdNode.Runtime(), cfgPath, reloader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "grpc server: %v\n", err)
		os.Exit(1)
	}
	grpcServer.SetPortraitAnalyzer(portraitAnalyzer)
	grpcServer.SetControlNode(thresholdNode)
	if clusterGroup != nil {
		cluster, err := grpcServer.EnableCluster(clusterGroup, clusterHost)
		if err != nil {
			log.Fatalf("[control_plane] cluster setup: %v", err)
		}
		defer cluster.Close()
		// Attach only after transport is live. Before quorum/bootstrap, serving
		// requests fail closed through the gate; peer synchronization still runs.
		thresholdNode.SetPolicyGate(func(ctx context.Context) error { return cluster.Admit(ctx) })
		log.Printf("[control_plane] cluster attached: id=%d group=%s peer=%s", cfg.Distributed.Raft.ID, cfg.Distributed.Raft.GroupID, cfg.Distributed.Raft.Listen)
	}

	go func() {
		log.Printf("Threshold gRPC server starting on %s\n", cfg.GRPC.ListenAddr)
		if err := grpcServer.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "grpc error: %v\n", err)
			os.Exit(1)
		}
	}()

	// ═══════════════════════════════════════════════════════
	//  Mode 3: 直连模式 (Direct Connect)
	// ═══════════════════════════════════════════════════════
	var tcpListener *tcplistener.Listener
	var tcpListenerErr <-chan error
	if cfg.DirectConnect.Enabled {
		dc := cfg.DirectConnect

		tcpCfg := tcplistener.Config{
			Enabled:    dc.Enabled,
			ListenAddr: dc.ListenAddr,
			CertFile:   dc.CertFile,
			KeyFile:    dc.KeyFile,
			CACertFile: dc.CACertFile,

			// 连接池
			MaxConns:                dc.MaxConns,
			BandwidthBytesPerSecond: dc.BandwidthBytesPerSecond,
			MaxPerHost:              dc.MaxPerHost,
			MaxLifetime:             config.ParseDuration(dc.MaxLifetime, 30*time.Minute),
			MaxIdle:                 config.ParseDuration(dc.MaxIdle, 5*time.Minute),

			// 清理
			JanitorInterval: config.ParseDuration(dc.JanitorInterval, 30*time.Second),

			// 超时
			DialTimeout:         config.ParseDuration(dc.DialTimeout, 5*time.Second),
			TLSHandshakeTimeout: config.ParseDuration(dc.TLSHandshakeTimeout, 10*time.Second),
			RequestReadTimeout:  config.ParseDuration(dc.RequestReadTimeout, 60*time.Second),
			WriteTimeout:        config.ParseDuration(dc.WriteTimeout, 10*time.Second),
			ReadTimeout:         config.ParseDuration(dc.ReadTimeout, 10*time.Second),

			// 帧限制
			MaxPayloadSize:  dc.MaxPayloadSize,
			MaxResponseSize: dc.MaxResponseSize,
		}
		// 动态key初始化
		var dynKeyMgr *dynkey.Manager
		if dc.DynamicKey.Enabled {
			var dkErr error
			dynKeyMgr, dkErr = dynkey.NewManager(dynkey.Config{
				Enabled:          dc.DynamicKey.Enabled,
				RotationSeconds:  dc.DynamicKey.RotationSeconds,
				ToleranceBuckets: dc.DynamicKey.ToleranceBuckets,
				MasterSecretEnv:  dc.DynamicKey.MasterSecretEnv,
			})
			if dkErr != nil {
				log.Printf("[dynkey] init failed: %v", dkErr)
			} else {
				log.Printf("[dynkey] initialized: rotation=%ds tolerance=%d", dynKeyMgr.RotationSeconds(), dynKeyMgr.ToleranceBuckets())
			}
		}
		tcpListener = tcplistener.New(
			tcpCfg, fpTree, alertQueue,
			tcplistener.Deps{
				Router:   r2,
				Engine:   engine,
				Portrait: ps,
				Analyzer: portraitAnalyzer,
				Node:     thresholdNode,
				Runtime:  thresholdNode.Runtime(),
				DynKey:   dynKeyMgr,
			},
		)

		startErr := make(chan error, 1)
		tcpListenerErr = startErr
		go func(listener *tcplistener.Listener) {
			log.Printf("Threshold direct-connect starting on %s\n", tcpCfg.ListenAddr)
			startErr <- listener.Start()
		}(tcpListener)

		select {
		case <-tcpListener.Ready():
			grpcServer.SetListenerLoad(tcpListener.LoadSnapshot)
			log.Printf("Threshold direct-connect ready on %s", tcpCfg.ListenAddr)
		case startErr := <-tcpListenerErr:
			if startErr == nil {
				startErr = fmt.Errorf("listener stopped before becoming ready")
			}
			fmt.Fprintf(os.Stderr, "tcplistener error: %v\n", startErr)
			log.Printf("[tcplistener] FAILED: %v", startErr)
			tcpListener.Close()
			grpcServer.GracefulStop()
			return
		}
	} else {
		fmt.Println("direct-connect mode disabled")
	}

	// --- 等待退出信号 ---
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)
	var raftFailed <-chan struct{}
	if clusterHost != nil {
		raftFailed = clusterHost.Done()
	}
	select {
	case <-quit:
	case <-raftFailed:
		log.Printf("[raft_transport] terminal failure; stopping this replica")
	case listenerErr := <-tcpListenerErr:
		if listenerErr != nil {
			log.Printf("[tcplistener] stopped unexpectedly: %v", listenerErr)
		} else {
			log.Printf("[tcplistener] stopped unexpectedly")
		}
	}
	fmt.Println("Threshold server shutting down...")
	if tcpListener != nil {
		tcpListener.Close()
	}
	grpcServer.GracefulStop()
}

func PrintServerConfig(cfg *config.ServerConfig) {
	dc := cfg.DirectConnect

	banner := `
╔══════════════════════════════════════════════════════════════╗
║             Threshold Server - Configuration                 ║
╚══════════════════════════════════════════════════════════════╝`

	fmt.Println(banner)

	// gRPC
	printSection("gRPC Layer", []kv{
		{"Listen Addr", cfg.GRPC.ListenAddr},
		{"Rate Limit", fmt.Sprintf("%d req/s", cfg.GRPC.RateLimit)},
		{"Bucket Size", fmt.Sprintf("%d", cfg.GRPC.BucketSize)},
	})

	// Router
	printSection("Router", []kv{
		{"Enabled", fmt.Sprintf("%v", cfg.Router.Enabled)},
		{"V2 Rules File", cfg.Router.R2Config},
		{"Consumers", fmt.Sprintf("%d", cfg.Router.Consumers)},
		{"Queue Size", fmt.Sprintf("%d", cfg.Router.QueueSize)},
	})

	// Dispatch
	printSection("Dispatch", []kv{
		{"Enabled", fmt.Sprintf("%v", cfg.Dispatch.Enabled)},
		{"Worker Range", fmt.Sprintf("[%d, %d]", cfg.Dispatch.MinWorkers, cfg.Dispatch.MaxWorkers)},
		{"ScaleUp Threshold", fmt.Sprintf("%d", cfg.Dispatch.ScaleUpThreshold)},
		{"Max Queue Size", fmt.Sprintf("%d", cfg.Dispatch.MaxQueueSize)},
	})

	// Fingerprint
	printSection("Fingerprint Engine", []kv{
		{"DB Path", cfg.Fingerprint.DBPath},
		{"Match Mode", cfg.Fingerprint.MatchMode},
	})

	// Portrait
	printSection("Portrait Engine", []kv{
		{"Enabled", fmt.Sprintf("%v", cfg.Portrait.Enable)},
		{"Engine", cfg.Portrait.Engine},
		{"Execution", "asynchronous"},
		{"Queue Size", fmt.Sprintf("%d", cfg.Portrait.QueueSize)},
		{"Shared DB Path", cfg.Fingerprint.DBPath},
		{"History Limit", fmt.Sprintf("%d", cfg.Portrait.HistoryLimit)},
	})

	// Output
	printSection("Output Layer", []kv{
		{"Buffer Size", fmt.Sprintf("%d", cfg.Output.MaxSize)},
		{"Sender Enabled", fmt.Sprintf("%v", cfg.Output.SenderEnable)},
		{"Sender Workers", fmt.Sprintf("%d", cfg.Output.SenderWorkers)},
		{"Sender Queue Size", fmt.Sprintf("%d", cfg.Output.SenderQueueSize)},
	})

	// TLS (gRPC)
	printSection("gRPC TLS", []kv{
		{"Enabled", fmt.Sprintf("%v", cfg.TLS.Enabled)},
		{"Cert File", cfg.TLS.CertFile},
		{"CA File", cfg.TLS.CAFile},
		{"Client Auth", fmt.Sprintf("%v", cfg.TLS.RequireClientAuth)},
	})

	// Mode 3: Direct Connect
	printSection("Mode 3 Direct Connect", []kv{
		{"Enabled", fmt.Sprintf("%v", dc.Enabled)},
		{"Listen Addr", dc.ListenAddr},
		{"Cert File", dc.CertFile},
		{"CA File", "./data/ca/ca.crt"},
		{"", ""},
		{"Max Conns", fmt.Sprintf("%d", dc.MaxConns)},
		{"Max Per Host", fmt.Sprintf("%d", dc.MaxPerHost)},
		{"Max Lifetime", dc.MaxLifetime},
		{"Max Idle", dc.MaxIdle},
		{"Janitor Interval", dc.JanitorInterval},
		{"", ""},
		{"Dial Timeout", dc.DialTimeout},
		{"TLS Handshake Timeout", dc.TLSHandshakeTimeout},
		{"Request Read Timeout", dc.RequestReadTimeout},
		{"Write Timeout", dc.WriteTimeout},
		{"Read Timeout", dc.ReadTimeout},
		{"", ""},
		{"Max Payload Size", fmtSize(dc.MaxPayloadSize)},
		{"Max Response Size", fmtSize(dc.MaxResponseSize)},
	})

	// Security Runtime
	printSection("Security Runtime", []kv{
		{"Enabled", fmt.Sprintf("%v", cfg.SecurityRuntime.Enabled)},
		{"Upstream Apps", fmt.Sprintf("%d", len(cfg.SecurityRuntime.Upstream.Apps))},
	})

	printSection("Node / Single Region", []kv{
		{"Distributed Enabled", fmt.Sprintf("%v", cfg.Distributed.Enabled)},
		{"Node ID", cfg.Distributed.NodeID},
		{"Sharding Mode", cfg.Distributed.Sharding.Mode},
		{"Hash", cfg.Distributed.Sharding.Hash},
		{"Slot Count", fmt.Sprintf("%d", cfg.Distributed.Sharding.SlotCount)},
	})

	// WAL
	printSection("Storage", []kv{
		{"WAL Dir", cfg.WALDir},
	})

	fmt.Println("════════════════════════════════════════════════════════════")
}

// ============================================================
// helpers
// ============================================================

type kv struct {
	key string
	val string
}

func printSection(title string, items []kv) {
	fmt.Printf("\n  ┌─ %s\n", title)
	for _, item := range items {
		if item.key == "" && item.val == "" {
			fmt.Println("  │")
			continue
		}
		if item.val == "" {
			fmt.Printf("  │  %-24s  (not set)\n", item.key)
		} else {
			fmt.Printf("  │  %-24s  %s\n", item.key, item.val)
		}
	}
	fmt.Println("  └──────────────────────────────────────────")
}

func fmtSize(bytes int) string {
	switch {
	case bytes >= 1<<20:
		return fmt.Sprintf("%d MB (%d bytes)", bytes>>20, bytes)
	case bytes >= 1<<10:
		return fmt.Sprintf("%d KB (%d bytes)", bytes>>10, bytes)
	default:
		return fmt.Sprintf("%d bytes", bytes)
	}
}
