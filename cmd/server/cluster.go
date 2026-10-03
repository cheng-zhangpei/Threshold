package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"Threshold/pkg/config"
	"Threshold/server/consensus"
)

func startConsensus(cfg *config.ServerConfig) (*consensus.Group, *consensus.Host, error) {
	rc := cfg.Distributed.Raft
	if !rc.Enabled {
		return nil, nil, nil
	}
	var peers []uint64
	if !rc.Join {
		for id := range rc.Peers {
			peers = append(peers, id)
		}
		sort.Slice(peers, func(i, j int) bool { return peers[i] < peers[j] })
	}
	g, err := consensus.Open(consensus.Config{ID: rc.ID, GroupID: rc.GroupID, Path: filepath.Join(cfg.Distributed.DataDir, "raft.db"), Peers: peers})
	if err != nil {
		return nil, nil, err
	}
	hc := consensus.HostConfig{Listen: rc.Listen, Peers: rc.Peers, Secret: os.Getenv(rc.SecretEnv), GroupID: rc.GroupID, Tick: time.Duration(rc.TickMS) * time.Millisecond, AllowLoopbackPlaintext: rc.AllowLoopbackPlaintext}
	hc.HealthListen = rc.HealthListen
	hc.PeerTimeout = time.Duration(rc.PeerTimeoutMS) * time.Millisecond
	if rc.CertFile != "" || rc.KeyFile != "" || rc.CAFile != "" {
		cert, err := tls.LoadX509KeyPair(rc.CertFile, rc.KeyFile)
		if err != nil {
			g.Close()
			return nil, nil, err
		}
		ca, err := os.ReadFile(rc.CAFile)
		if err != nil {
			g.Close()
			return nil, nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			g.Close()
			return nil, nil, fmt.Errorf("invalid raft CA")
		}
		hc.ServerTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
		hc.ClientTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, RootCAs: pool}
	}
	h, err := consensus.StartHost(g, hc)
	if err != nil {
		g.Close()
		return nil, nil, err
	}
	return g, h, nil
}
