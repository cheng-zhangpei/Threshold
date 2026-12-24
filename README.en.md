# Threshold

[中文](README.md) · [Usage guide](doc/USAGE.en.md) · [Architecture walkthrough (Chinese)](doc/Threshold-控制面复盘.md)

Threshold is a distributed security gateway written in Go. It authenticates devices, controls application access and supports pluggable checks on Agent messages. Run a standalone gateway or manage independent Raft groups with the Kubernetes Operator.

## How a connection reaches a gateway

1. **Cluster selection.** A client can use a fixed discovery address or ask [Navigator](navigator/README.md) for one. Navigator checks the device certificate and original target, then considers cluster pressure and backend location.
2. **Node selection.** The client follows Watch or Delta ADS. By default, Gateway Manager compares two random candidates using cached load and local connection reservations.
3. **Traffic.** The proxy connects directly to the chosen gateway. The gateway verifies the device and target before dialing an allowed backend. Neither Navigator nor the control plane handles application bytes.

The diagram starts after assignment. Each ThresholdCluster has its own StatefulSet and Raft group. Separate Operator modes manage gateway membership and control-plane deployments.

![Two independent gateway clusters, their discovery services and direct client traffic](doc/threshold-figures/overview.png)

## Build and test

Use Git and Go 1.25.10. These checks do not start a cluster or install interception rules.

```bash
git clone https://github.com/cheng-zhangpei/Threshold.git
cd Threshold
go test ./navigator ./client/gateway ./controlplane/discovery
go build ./cmd/server ./cmd/adminctl ./cmd/client ./cmd/threshold-navigator
(cd operator && go build ./cmd/operator ./cmd/controlplane)
```

See the [usage guide](doc/USAGE.en.md) for executable builds, TLS and deployment. Build matching components from one revision. [Historical images](doc/USAGE.en.md#image-usage) do not represent current source.

## Deployment and scope

- [Transparent proxy](client/intercept/iptables/README.md): Linux REDIRECT, LD_PRELOAD Hook and SOCKS5/gRPC are different entry paths. Stream V1 forwards bytes and supports half-close and EOF; it does not automatically parse HTTP or Agent messages.
- [Control plane](controlplane/README.md) and [Dashboard](dashboard/README.md): discovery, online configuration and read-only gateway monitoring. Raft replicates policy and device state, not TCP sessions.
- [Operator](operator/README.md): staged membership changes, retained PVCs and restart recovery. [Historical acceptance](operator/SCALING_ACCEPTANCE_20261009.md) covers 3→5→3 on single-node minikube, not multi-host availability.
- [Agent plugins](doc/Agent语义插件平台-接口开发与配置指南.md): ordered Analyze, Transform and Validate hooks on supported operations. Protocol coverage includes synchronous JSON MCP `tools/call`, stateless text A2A `message/send` subsets and project dialogue envelopes, not arbitrary streams or universal attack detection.
