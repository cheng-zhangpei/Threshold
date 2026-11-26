# Threshold

[English](README.en.md) · [中文使用指南](doc/USAGE.zh-CN.md) · [English usage guide](doc/USAGE.en.md)

Threshold 是一个用 Go 开发、面向 Agent 通信安全扩展的安全代理。它提供设备接入认证、受控应用路由、可配置的 Agent 协议与语义处理、Raft 控制面，以及 Kubernetes Operator。

项目把通用 TCP 传输和应用语义安全分开：能代理某种协议，不等于已经理解其业务操作。当前 Agent 功能是可扩展的安全处理平台，不是完整的提示注入防御或大模型意图识别产品。

## 从哪里开始

| 你的目标 | 入口 |
| --- | --- |
| 编译、运行客户端、部署 Server、排查问题 | [中文使用指南](doc/USAGE.zh-CN.md) |
| 部署 Kubernetes 集群和日常运维 | [云原生管理员手册](operator/delivery/CLOUD_NATIVE_ADMIN_GUIDE.md)、[配置指南](operator/delivery/CONFIG_GUIDE.md) |
| 理解 Operator 的扩缩容、恢复与版本控制 | [Operator](operator/README.md)、[成员协调 Review](operator/SCALING_REVIEW.md) |
| 开发外部 Agent 语义插件 | [接口、开发与配置指南](doc/Agent语义插件平台-接口开发与配置指南.md) |
| 查看实际验证范围 | [集群验收](operator/SCALING_ACCEPTANCE_20261009.md)、[语义插件测试](doc/Agent语义插件平台-测试与镜像记录-20261019.md) |

## 当前能力

- **接入与传输**：Mode2 SOCKS5 Gateway → gRPC；Mode3 Linux TCP Hook → TLS Listener。保留 Mode1 兼容入口。完整操作路径共用处理逻辑；Mode3 Stream V1 提供双向字节流、半关闭和 EOF 处理。
- **基础安全**：设备指纹与登记/撤销、动态密钥认证或 mTLS、受控后端选择、连接级访问控制。HTTP 路径另有跨 App 授权、身份头处理及字段清洗。
- **Agent 扩展**：可配置的协议解析和基础策略；独立 gRPC 语义服务提供 Analyze、Transform、Validate，每个 hook 支持有序多插件。默认实现以确定性规则检测、脱敏、校验为主。
- **分布式控制面**：一个 Server 进程运行一个 Raft Group 副本，复制已接入控制面的设备和管理状态、运行配置。TCP 会话与业务字节流不进 Raft。
- **Kubernetes 运维**：一个 namespace 内可协调多个独立 ThresholdCluster；每个 CR 对应一个 StatefulSet 和一个 Raft Group。逐成员扩缩容、PVC 保留、退役 ID 不复用、重启后重新观察并继续协调。

Agent 协议支持有明确边界：MCP 的同步 JSON `tools/call` 子集、A2A 的无状态文本 `message/send` 子集及项目定义的对话封装。不声称完整覆盖 MCP/A2A、SSE 或任意 TCP 流的 L7 解析；不透明 Stream 不自动获得语义插件能力。

## Docker Hub 镜像与版本

公开仓库：[threshold-server](https://hub.docker.com/r/chengzhangpei/threshold-server) · [threshold-operator](https://hub.docker.com/r/chengzhangpei/threshold-operator)。

以下标签于 **2026-11-26** 通过 Docker Hub 标签 API 查询确认存在；运行验收以仓库报告为准，不代表本次重新拉取或部署。

| 镜像标签 | 状态 |
| --- | --- |
| `chengzhangpei/threshold-server:20261009-control-v2` | 历史三／五节点验收使用的 Server |
| `chengzhangpei/threshold-operator:20261009-control-v4` | 与上一行配套的历史 Operator |
| `chengzhangpei/threshold-operator:20261019-semantic-hooks-v1` | Hub 有此标签；不是当前 main 的镜像，不扩大其 K8S 验收范围 |

固定 digest 和拉取命令见[镜像使用](doc/USAGE.zh-CN.md#镜像使用)。此次未查询到 Server 的 `20261019-semantic-hooks-v1` 标签，不将本机构建记录当成发布记录。

**当前 main 已包含上述验收镜像之后的改动**，包括子资源 Informer 缓存和成员 `confVersion` CAS。尚无本轮新版配套镜像及 Kubernetes 验收；不要将当前源码编译的 Operator/adminctl 与旧 Server 混用来执行成员变更。不要假定有 `latest`。

## 从源码开始

需要 Git 和 Go 1.25.10（以两个 `go.mod` 为准）。Linux TCP Hook 另需 Linux/WSL、CMake、C 编译器、OpenSSL 开发库。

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

这只完成编译和帮助检查。Server 仍需配置、证书、密钥与独立可写目录；参见[部署步骤](doc/USAGE.zh-CN.md)。现有 YAML 是配置参考，不能直接当作生产配置。

## 验证与边界

```bash
go test ./server/consensus ./server/node ./server/grpc ./cmd/adminctl
(cd operator && go test ./... -count=1 -timeout=180s)
```

历史真实 minikube 验收包含两轮 3→5→3、动态 App、Leader 重启、扩容中 Operator 重启和真实业务检查。它是单物理节点环境，不证明跨宿主机高可用。新版成员版本控制另有真实三／五 Server 多进程回归，但未升级到 K8S。运行集成测试前先阅读报告中的副作用、依赖和环境要求。

当前不提供 Operator 多实例选主、自动证书/Token 轮换、自动滚动升级、分片或会话迁移；7/9 目标的代码支持不等于完成同级集群验收。默认算法的可运行性不等于通用语义攻击防御有效性。

## 项目目录

- `cmd/`：Server、客户端、adminctl、外部语义服务等入口。
- `server/`：接入、Security Runtime、Sender、画像、控制面及 Raft。
- `pkg/proto/`：业务、管理和插件 gRPC 契约。
- `libthreshold/`：Linux 透明接入动态库。
- `operator/`：独立 Go 模块、CRD、RBAC、控制器与交付指南。
- `config/`、`scripts/`、`doc/`：配置参考、测试工具和技术文档。

密钥、Token、kubeconfig 和私有数据不得提交或写入镜像。各成员独占数据库/WAL 数据目录；TLS 失败不能通过明文降级或绕过证书检查解决。
