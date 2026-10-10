//go:build ignore

// 显式运行的 Operator 配置兼容性探针；不启动服务，也不接触集群和 Secret。
package main

import (
	"Threshold/pkg/config"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		panic("three generated YAML paths required")
	}
	group := ""
	for i, path := range os.Args[1:] {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		cfg, err := config.ParseServerConfig(raw)
		if err != nil {
			panic(err)
		}
		r := cfg.Distributed.Raft
		if r.ID != uint64(i+1) || len(r.Peers) != 3 || !r.Enabled || r.Join || r.AllowLoopbackPlaintext || r.HealthListen != "0.0.0.0:7002" || cfg.GRPC.ListenAddr != "0.0.0.0:50051" || cfg.DirectConnect.ListenAddr != "0.0.0.0:8443" {
			panic("generated node contract mismatch")
		}
		if i == 0 {
			group = r.GroupID
		}
		if r.GroupID != group {
			panic("group mismatch")
		}
	}
	fmt.Println("PASS: all three generated YAML files accepted by actual Server parser")
}
