package config

import (
	decisionv2 "Threshold/server/decision/v2"
	"fmt"
	"log"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// ============================================================
// ServerConfig 服务端配置
// ============================================================

type ServerConfig struct {
	GRPC            GRPCConfig            `yaml:"grpc"`
	Router          RouterConfig          `yaml:"router"`
	Dispatch        DispatchConfig        `yaml:"dispatch"`
	Fingerprint     FingerprintConfig     `yaml:"fingerprint"`
	Portrait        PortraitConfig        `yaml:"portrait"`
	Output          OutputConfig          `yaml:"output"`
	Alert           AlertConfig           `yaml:"alert"`
	TLS             TLSConfig             `yaml:"tls"`
	DirectConnect   DirectConnectConfig   `yaml:"direct_connect"`
	SecurityRuntime SecurityRuntimeConfig `yaml:"security_runtime"`
	Distributed     DistributedConfig     `yaml:"distributed"`
	WALDir          string                `yaml:"wal_dir"`
}

// DistributedConfig 描述分布式兼容层的进程级配置。Enabled 当前只控制
// Node 身份约束；Raft.Enabled 显式启用单组控制面复制，不启用分片。
type DistributedConfig struct {
	Enabled  bool           `yaml:"enabled"`
	NodeID   string         `yaml:"node_id"`
	DataDir  string         `yaml:"data_dir"`
	Sharding ShardingConfig `yaml:"sharding"`
	Raft     RaftConfig     `yaml:"raft"`
}

// RaftConfig opts into a single replicated control-plane group. Peer endpoints
// bootstrap known peers; add-learner commits new endpoints with membership.
// Joining nodes set join=true and never bootstrap a second group.
type RaftConfig struct {
	Enabled                bool              `yaml:"enabled"`
	ID                     uint64            `yaml:"id"`
	GroupID                string            `yaml:"group_id"`
	Listen                 string            `yaml:"listen"`
	HealthListen           string            `yaml:"health_listen"`
	Peers                  map[uint64]string `yaml:"peers"`
	Join                   bool              `yaml:"join"`
	SecretEnv              string            `yaml:"secret_env"`
	TickMS                 int               `yaml:"tick_ms"`
	PeerTimeoutMS          int               `yaml:"peer_timeout_ms"`
	CertFile               string            `yaml:"cert_file"`
	KeyFile                string            `yaml:"key_file"`
	CAFile                 string            `yaml:"ca_file"`
	AllowLoopbackPlaintext bool              `yaml:"allow_loopback_plaintext"`
}

// ShardingConfig 固化分片协议参数。兼容阶段只接受 legacy 单 Region，
// 但仍提前固定哈希算法和 Slot 数，避免未来迁移时重新分布全部 UUID。
type ShardingConfig struct {
	Mode      string `yaml:"mode"`
	Hash      string `yaml:"hash"`
	SlotCount uint32 `yaml:"slot_count"`
}

type DirectConnectConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	CACertFile string `yaml:"ca_cert_file"`

	MaxConns                int    `yaml:"max_conns"`
	BandwidthBytesPerSecond uint64 `yaml:"bandwidth_bytes_per_second"`
	MaxPerHost              int    `yaml:"max_per_host"`
	MaxLifetime             string `yaml:"max_lifetime"`
	MaxIdle                 string `yaml:"max_idle"`

	JanitorInterval string `yaml:"janitor_interval"`

	DialTimeout         string `yaml:"dial_timeout"`
	TLSHandshakeTimeout string `yaml:"tls_handshake_timeout"`
	RequestReadTimeout  string `yaml:"request_read_timeout"`
	WriteTimeout        string `yaml:"write_timeout"`
	ReadTimeout         string `yaml:"read_timeout"`

	MaxPayloadSize  int          `yaml:"max_payload_size"`
	MaxResponseSize int          `yaml:"max_response_size"`
	DynamicKey      DynKeyConfig `yaml:"dynamic_key"`
}

// DynKeyConfig 动态密钥配置
type DynKeyConfig struct {
	Enabled          bool   `yaml:"enabled"`
	RotationSeconds  int    `yaml:"rotation_seconds"`  // 默认 60
	ToleranceBuckets int    `yaml:"tolerance_buckets"` // 默认 1
	MasterSecretEnv  string `yaml:"master_secret_env"` // 环境变量名

	// 连接池独立配置
	PoolMaxConns    int    `yaml:"pool_max_conns"`    // 默认 500
	PoolMaxPerHost  int    `yaml:"pool_max_per_host"` // 默认 10
	PoolMaxLifetime string `yaml:"pool_max_lifetime"` // 默认 10m
	PoolMaxIdle     string `yaml:"pool_max_idle"`     // 默认 2m
}

type OutputConfig struct {
	MaxSize         int  `yaml:"max_size"`
	SenderEnable    bool `yaml:"sender_enable"`
	SenderWorkers   int  `yaml:"sender_workers"`
	SenderQueueSize int  `yaml:"sender_queue_size"`
}

type GRPCConfig struct {
	ListenAddr string       `yaml:"listen_addr"`
	RateLimit  int          `yaml:"rate_limit"`
	BucketSize int          `yaml:"bucket_size"`
	DynamicKey DynKeyConfig `yaml:"dynamic_key"`
}

type DispatchConfig struct {
	Enabled                bool `yaml:"enabled"`
	MinWorkers             int  `yaml:"min_workers"`
	MaxWorkers             int  `yaml:"max_workers"`
	ScaleUpThreshold       int  `yaml:"scale_up_threshold"`
	ScaleUpStep            int  `yaml:"scale_up_step"`
	MaxQueueSize           int  `yaml:"max_queue_size"`
	IdleTimeoutSec         int  `yaml:"idle_timeout_sec"`
	HealthCheckIntervalSec int  `yaml:"health_check_interval_sec"`
}

type FingerprintConfig struct {
	DBPath     string            `yaml:"db_path"`
	MatchMode  string            `yaml:"match_mode"`
	Dimensions []DimensionPolicy `yaml:"dimensions"`
}

var presetModes = map[string]map[string]string{
	"strict": {
		"os": "block", "ip": "block", "port": "block", "protocol": "block",
	},
	"standard": {
		"os": "block", "ip": "audit", "port": "audit", "protocol": "audit",
	},
	"relaxed": {
		"os": "audit", "ip": "audit", "port": "audit", "protocol": "audit",
	},
}

type DimensionPolicy struct {
	Name   string `yaml:"name"`
	Action string `yaml:"action"`
}

type PortraitConfig struct {
	Enable          bool                    `yaml:"enable"`
	Engine          string                  `yaml:"engine"`
	QueueSize       int                     `yaml:"queue_size"`
	DBPath          string                  `yaml:"db_path"`
	HistoryLimit    int                     `yaml:"history_limit"`
	WindowSeconds   int                     `yaml:"window_seconds"`
	BlockTTLSeconds int                     `yaml:"block_ttl_seconds"`
	MaxSubjects     int                     `yaml:"max_subjects"`
	MaxWindowEvents int                     `yaml:"max_window_events"`
	Algorithm       decisionv2.EngineConfig `yaml:"algorithm"`
}

type AlertConfig struct {
}

type TLSConfig struct {
	Enabled           bool   `yaml:"enabled"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	CAFile            string `yaml:"ca_file"`
	RequireClientAuth bool   `yaml:"require_client_auth"`
}

type ClientConfig struct {
	Redirect  RedirectConfig  `yaml:"redirect"`
	Collector CollectorConfig `yaml:"collector"`
	Proxy     ProxyConfig     `yaml:"proxy"`
	TLS       TLSConfig       `yaml:"tls"`
}

type RedirectConfig struct {
	LocalPort  int    `yaml:"local_port"`
	TargetHost string `yaml:"target_host"`
	TargetPort int    `yaml:"target_port"`
}

type CollectorConfig struct {
}

type ProxyConfig struct {
	ListenAddr string `yaml:"listen_addr"`
	ServerAddr string `yaml:"server_addr"`
	DeviceUUID string `yaml:"device_uuid"`
}

// LoadServerConfig 在默认值上覆盖 YAML，并在返回前拒绝尚未实现或会改变
// 分片结果的配置，确保非法分布式配置不会进入主程序装配阶段。
func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseServerConfig(data)
}

// ParseServerConfig parses a complete server YAML document from memory. The
// control plane uses this entry point so an administrator submits immutable
// configuration content rather than a path that only exists on one node.
func ParseServerConfig(data []byte) (*ServerConfig, error) {
	cfg := DefaultServerConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if err := ValidateDistributedConfig(cfg.Distributed); err != nil {
		return nil, fmt.Errorf("distributed config: %w", err)
	}
	if err := cfg.SecurityRuntime.ClusterSecurity.Validate(); err != nil {
		return nil, fmt.Errorf("security runtime: %w", err)
	}
	if err := ValidatePortraitConfig(cfg.Portrait); err != nil {
		return nil, fmt.Errorf("portrait config: %w", err)
	}
	return cfg, nil
}

// ValidatePortraitConfig keeps engine selection explicit. Silently accepting
// an unknown engine could unexpectedly weaken request admission.
func ValidatePortraitConfig(cfg PortraitConfig) error {
	if !cfg.Enable {
		return nil
	}
	switch cfg.Engine {
	case "legacy", "v2":
	default:
		return fmt.Errorf("engine must be legacy or v2, got %q", cfg.Engine)
	}
	if cfg.QueueSize <= 0 {
		return fmt.Errorf("queue_size must be positive, got %d", cfg.QueueSize)
	}
	if cfg.HistoryLimit < 1 || cfg.HistoryLimit > 50 {
		return fmt.Errorf("history_limit must be in [1,50]")
	}
	if cfg.WindowSeconds <= 0 || cfg.BlockTTLSeconds <= 0 || cfg.MaxSubjects <= 0 || cfg.MaxWindowEvents <= 0 {
		return fmt.Errorf("window, TTL and resource budgets must be positive")
	}
	if err := decisionv2.ValidateConfig(cfg.Algorithm); err != nil {
		return err
	}
	return nil
}

// ValidateDistributedConfig 校验当前单 Region 兼容层真正支持的配置范围。
// 当 static/meta、其他哈希或可变 SlotCount 尚未实现时一律 fail-closed。
func ValidateDistributedConfig(cfg DistributedConfig) error {
	if cfg.Raft.Enabled {
		if cfg.Raft.PeerTimeoutMS != 0 && (cfg.Raft.PeerTimeoutMS < 1000 || cfg.Raft.PeerTimeoutMS > 60000) {
			return fmt.Errorf("raft peer_timeout_ms must be 1000..60000, or 0 for 5000ms default")
		}
		if !cfg.Enabled || cfg.Raft.ID == 0 || cfg.Raft.GroupID == "" || cfg.DataDir == "" || cfg.Raft.Listen == "" || cfg.Raft.SecretEnv == "" || cfg.Raft.TickMS < 10 {
			return fmt.Errorf("raft requires distributed mode, stable ID/group, data_dir, listen, secret_env and tick_ms>=10")
		}
		if cfg.Raft.Peers[cfg.Raft.ID] == "" {
			return fmt.Errorf("raft peers must contain self advertised address")
		}
		if !cfg.Raft.AllowLoopbackPlaintext && (cfg.Raft.CertFile == "" || cfg.Raft.KeyFile == "" || cfg.Raft.CAFile == "") {
			return fmt.Errorf("raft TLS certificate/key/CA required")
		}
	}
	if cfg.Enabled && cfg.NodeID == "" {
		return fmt.Errorf("node_id is required when distributed mode is enabled")
	}
	if cfg.Sharding.Mode != "legacy" {
		return fmt.Errorf("sharding mode %q is not supported by the single-region compatibility layer", cfg.Sharding.Mode)
	}
	if cfg.Sharding.Hash != "fnv1a64" {
		return fmt.Errorf("sharding hash %q is unsupported", cfg.Sharding.Hash)
	}
	if cfg.Sharding.SlotCount != 16384 {
		return fmt.Errorf("slot_count must be 16384, got %d", cfg.Sharding.SlotCount)
	}
	return nil
}

func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultClientConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func DefaultServerConfig() *ServerConfig {
	return &ServerConfig{
		GRPC: GRPCConfig{
			ListenAddr: ":50051",
			RateLimit:  1000,
			BucketSize: 2000,
			DynamicKey: DynKeyConfig{
				Enabled:          false,
				RotationSeconds:  60,
				ToleranceBuckets: 1,
				MasterSecretEnv:  "THRESHOLD_MASTER_SECRET",
			},
		},
		Router: RouterConfig{
			Enabled:           true,
			R2Config:          "configs/router_rules.yaml",
			Rules:             nil,
			Consumers:         4,
			QueueSize:         4096,
			OperationRiskFile: "",
		},
		Dispatch: DispatchConfig{
			Enabled:                true,
			MinWorkers:             2,
			MaxWorkers:             64,
			ScaleUpThreshold:       100,
			ScaleUpStep:            4,
			MaxQueueSize:           10000,
			IdleTimeoutSec:         30,
			HealthCheckIntervalSec: 5,
		},
		Fingerprint: FingerprintConfig{
			DBPath:    "data/fingerprint.db",
			MatchMode: "standard",
		},
		Portrait: PortraitConfig{
			WindowSeconds: 60, BlockTTLSeconds: 900, MaxSubjects: 10000, MaxWindowEvents: 4096,
			Algorithm:    decisionv2.DefaultEngineConfig(),
			Enable:       true,
			Engine:       "v2",
			QueueSize:    4096,
			DBPath:       "data/portrait.db",
			HistoryLimit: 10,
		},
		Output: OutputConfig{
			MaxSize:         10000,
			SenderEnable:    true,
			SenderWorkers:   4,
			SenderQueueSize: 1024,
		},
		Alert: AlertConfig{},
		TLS: TLSConfig{
			Enabled:           false,
			CertFile:          "",
			KeyFile:           "",
			CAFile:            "",
			RequireClientAuth: false,
		},
		DirectConnect: DirectConnectConfig{
			Enabled:             false,
			ListenAddr:          ":9999",
			CertFile:            "certs/server.crt",
			KeyFile:             "certs/server.key",
			CACertFile:          "./data/ca/ca.crt",
			MaxConns:            1000,
			MaxPerHost:          20,
			MaxLifetime:         "30m",
			MaxIdle:             "5m",
			JanitorInterval:     "30s",
			DialTimeout:         "5s",
			TLSHandshakeTimeout: "10s",
			RequestReadTimeout:  "60s",
			WriteTimeout:        "10s",
			ReadTimeout:         "10s",
			MaxPayloadSize:      1 << 20,
			MaxResponseSize:     10 << 20,
			DynamicKey: DynKeyConfig{
				Enabled:          false,
				RotationSeconds:  60,
				ToleranceBuckets: 1,
				MasterSecretEnv:  "THRESHOLD_MASTER_SECRET",
				PoolMaxConns:     500,
				PoolMaxPerHost:   10,
				PoolMaxLifetime:  "10m",
				PoolMaxIdle:      "2m",
			},
		},
		SecurityRuntime: SecurityRuntimeConfig{
			Enabled: false,
		},
		Distributed: DistributedConfig{
			Enabled: false,
			DataDir: "./data/distributed",
			Sharding: ShardingConfig{
				Mode:      "legacy",
				Hash:      "fnv1a64",
				SlotCount: 16384,
			},
		},
		WALDir: "./data/wal",
	}
}

func DefaultClientConfig() *ClientConfig {
	return &ClientConfig{
		Redirect: RedirectConfig{
			LocalPort: 8080,
		},
		Proxy: ProxyConfig{
			ListenAddr: ":9090",
			ServerAddr: "localhost:50051",
		},
		TLS: TLSConfig{
			Enabled: false,
		},
	}
}

func ParseDuration(s string, defaultVal time.Duration) time.Duration {
	if s == "" {
		return defaultVal
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		log.Printf("WARN: invalid duration %q, using default %v", s, defaultVal)
		return defaultVal
	}
	return d
}
