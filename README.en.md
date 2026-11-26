# Threshold

[中文](README.md) · [English usage guide](doc/USAGE.en.md) · [中文使用指南](doc/USAGE.zh-CN.md)

Threshold is a Go security proxy and extensible platform for Agent communication security. It combines device authentication, controlled application routing, configurable Agent protocol/semantic processing, a Raft-backed control plane, and a Kubernetes Operator.

Transport transparency and application semantics are separate capabilities. Forwarding a protocol does not imply understanding its operations. This project is not a complete prompt-injection defense or LLM intent-detection product.

## Start here

| Goal | Documentation |
| --- | --- |
| Build, deploy, connect clients, troubleshoot | [English usage guide](doc/USAGE.en.md) |
| Kubernetes administration | [Chinese administrator manual](operator/delivery/CLOUD_NATIVE_ADMIN_GUIDE.md), [configuration reference](operator/delivery/CONFIG_GUIDE.md) |
| Operator lifecycle and membership concurrency | [Operator overview](operator/README.md), [review path](operator/SCALING_REVIEW.md) |
| External Agent semantic plugins | [Interface and configuration guide, Chinese](doc/Agent语义插件平台-接口开发与配置指南.md) |
| Executed tests and limitations | [Cluster acceptance](operator/SCALING_ACCEPTANCE_20261009.md), [semantic plugin tests](doc/Agent语义插件平台-测试与镜像记录-20261019.md) |

## Capabilities

- **Ingress and transport:** Mode2 SOCKS5 Gateway → gRPC; Mode3 Linux TCP Hook → TLS Listener. Mode1 remains available for compatibility. Complete-operation paths share processing logic; Mode3 Stream V1 supports bidirectional bytes, half-close, and EOF.
- **Base security:** device registration/revocation and fingerprint matching, dynamic-key authentication or mTLS, controlled upstream routing, and connection-level authorization. HTTP additionally supports cross-App authorization, identity-header handling, and field scrubbing.
- **Agent extensions:** configurable protocol parsing and basic policies; external gRPC Analyze/Transform/Validate hooks, each with ordered plugin chains. Defaults are deterministic detection, redaction, and validation rules.
- **Replicated control plane:** one Raft Group replica per Server process; replication of integrated device/administrative state and runtime configuration, not TCP sessions or application bytes.
- **Kubernetes operations:** multiple independent ThresholdCluster resources within one watched namespace, each with a StatefulSet and Raft Group; staged membership changes, retained PVCs, non-reused retired member IDs, and restart recovery.

Agent support is deliberately scoped: synchronous JSON MCP `tools/call`, stateless text A2A `message/send`, and project-defined dialogue envelopes. Full MCP/A2A compatibility, SSE, and arbitrary-stream L7 parsing are not claimed. Opaque Stream traffic does not automatically receive semantic inspection.

## Docker Hub and release status

Public repositories: [threshold-server](https://hub.docker.com/r/chengzhangpei/threshold-server), [threshold-operator](https://hub.docker.com/r/chengzhangpei/threshold-operator).

The following tags were confirmed through the Docker Hub tags API on **2026-11-26**. Runtime evidence comes from the linked reports, not a new deployment performed for this README.

| Tag | Status |
| --- | --- |
| `chengzhangpei/threshold-server:20261009-control-v2` | Server used in historical three/five-member acceptance |
| `chengzhangpei/threshold-operator:20261009-control-v4` | Matching historical Operator |
| `chengzhangpei/threshold-operator:20261019-semantic-hooks-v1` | Published tag; not an image of current main or an additional K8S acceptance claim |

See [image usage](doc/USAGE.en.md#image-usage) for pinned digests. The Server tag `20261019-semantic-hooks-v1` was not returned by this lookup; a local build is not evidence of publication.

**Current main is newer than these accepted images**, including child-resource Informer caching and membership `confVersion` CAS. A new matching image pair has not been accepted on Kubernetes in this round. Do not use a current-source Operator/adminctl with an old Server for membership changes. Do not assume a `latest` tag exists.

## Build from source

Use Git and Go 1.25.10 as declared by the modules. The transparent Hook additionally requires Linux/WSL, CMake, a C compiler, and OpenSSL development libraries.

```bash
git clone https://github.com/cheng-zhangpei/Threshold.git
cd Threshold
mkdir -p bin
go build -o bin/threshold-server ./cmd/server
go build -o bin/adminctl ./cmd/adminctl
go build -o bin/threshold-client ./cmd/client
(cd operator && go build -o ../bin/threshold-operator ./cmd/operator)
./bin/threshold-server -h
./bin/threshold-operator -h
```

These commands build binaries and display help; they do not provision a working gateway. Configuration, certificates, secrets, and writable per-instance storage are still required. Follow the [usage guide](doc/USAGE.en.md). Checked-in YAML files are references, not production-ready configurations.

## Verification and limits

```bash
go test ./server/consensus ./server/node ./server/grpc ./cmd/adminctl
(cd operator && go test ./... -count=1 -timeout=180s)
```

Historical minikube acceptance includes two 3→5→3 cycles, live App updates, Leader restart, Operator restart during scale-out, and real traffic checks. One physical node does not establish cross-host availability. The new membership-version path has three/five-process Server regression coverage, but no new Kubernetes deployment. Read each integration test's dependencies and side effects before running it.

Operator leader election, automatic certificate/Token rotation, automatic rolling upgrades, sharding, and session migration are not provided. Support for target sizes 7/9 is not equivalent to cluster acceptance at those sizes. Runnable default semantic rules are not proof of general attack-detection effectiveness.

## Repository

- `cmd/`: Server, client, adminctl, and external semantic service entry points.
- `server/`: ingress, Security Runtime, Sender, portraits, control plane, and Raft.
- `pkg/proto/`: data-plane, management, and plugin contracts.
- `libthreshold/`: Linux transparent client library.
- `operator/`: separate Go module, CRD, RBAC, controllers, and delivery guides.
- `config/`, `scripts/`, `doc/`: references, test tooling, and technical documentation.

Never commit credentials, kubeconfig, or private data, or embed them in images. Each member owns its database/WAL directory. Do not bypass certificate verification or downgrade to plaintext to resolve TLS failures.
