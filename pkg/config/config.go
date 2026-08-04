package config

import (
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
	WALDir          string                `yaml:"wal_dir"`
}

type DirectConnectConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`

	MaxConns    int    `yaml:"max_conns"`
	MaxPerHost  int    `yaml:"max_per_host"`
	MaxLifetime string `yaml:"max_lifetime"`
	MaxIdle     string `yaml:"max_idle"`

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
	ListenAddr string `yaml:"listen_addr"`
	RateLimit  int    `yaml:"rate_limit"`
	BucketSize int    `yaml:"bucket_size"`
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
	Enable       bool   `yaml:"enable"`
	DBPath       string `yaml:"db_path"`
	HistoryLimit int    `yaml:"history_limit"`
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

func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultServerConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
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
			Enable:       true,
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
