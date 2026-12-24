# Threshold

[English](README.en.md) · [使用指南](doc/USAGE.zh-CN.md) · [架构图解](doc/Threshold-控制面复盘.md) · [文档索引](doc/README.md)

Threshold 是用 Go 实现的分布式安全网关，支持透明 TCP 代理、设备认证、应用访问控制和 Agent 消息检查。可以单机运行，也可以用 Kubernetes Operator 管理多个独立的 Raft 集群。

## 一条连接如何找到网关？

1. **选集群**。多集群环境下，客户端用设备证书和原始目标向 [Navigator](navigator/README.md) 请求发现地址。Navigator 先检查授权，再按集群负载与后端位置选择控制面。单集群可直接指定入口。
2. **选节点**。客户端通过 Watch 或 Delta ADS 接收网关名单与负载。新连接在本地选址，默认随机比较两个候选的资源压力。已有连接不会因为评分变化而迁移。
3. **发业务数据**。本地代理直连选中的网关。网关验证设备、检查目标，再连接获准的后端。Navigator、控制面和 Raft 都不转发业务字节。

下图展示分配完成后的两组客户端。每个 ThresholdCluster 对应一个 StatefulSet 和独立 Raft 组。业务 Operator 协调成员变更，另一种 Operator 运行模式负责部署各自的控制面。

![双集群架构：Operator 管理两组网关，客户端订阅各自的控制面并直连业务节点](doc/threshold-figures/overview.png)

[六张图看懂采集、分发和客户端选址](doc/Threshold-控制面复盘.md) · [只读监控 Dashboard](dashboard/README.md)

## 从哪里开始

| 目标 | 入口 |
| --- | --- |
| 部署单机、连接客户端或排查故障 | [使用指南](doc/USAGE.zh-CN.md) |
| 在 Linux 上透明接管指定应用的 TCP 连接 | [iptables 规则与本地代理](client/intercept/iptables/README.md) |
| 部署网关集群、扩缩容和恢复 | [Operator](operator/README.md) · [成员协调](operator/SCALING_REVIEW.md) |
| 开启服务发现和在线配置 | [独立控制面](controlplane/README.md) · [跨集群分配](navigator/README.md) |
| 开发 Agent 安全插件 | [协议与基础策略](doc/Agent协议插件与组合Policy-设计配置及验收.md) · [语义插件](doc/Agent语义插件平台-接口开发与配置指南.md) |

## 从源码验证

使用 Git 和 Go 1.25.10。以下命令不需要 Kubernetes，不会安装拦截规则或启动网关。

```bash
git clone https://github.com/cheng-zhangpei/Threshold.git
cd Threshold
go test ./navigator ./client/gateway ./controlplane/discovery
go build ./cmd/server ./cmd/adminctl ./cmd/client ./cmd/threshold-navigator
(cd operator && go build ./cmd/operator ./cmd/controlplane)
```

生成可执行文件、配置证书和启动服务见[使用指南](doc/USAGE.zh-CN.md)。统一从同一提交构建；[历史镜像](doc/USAGE.zh-CN.md#镜像使用)不能代表当前源码的功能。

## 能力边界

- **传输与解析**：支持 SOCKS5/gRPC、Linux 动态库 Hook 和 iptables 透明代理。Stream V1 处理双向字节流、半关闭和 EOF。只有能解析完整操作的路径才执行 HTTP 字段清洗或 Agent 语义检查。
- **Agent 安全**：支持同步 JSON MCP `tools/call`、无状态文本 A2A `message/send` 子集和项目对话格式。外部 gRPC 插件按 Analyze、Transform、Validate 顺序执行，不代表完整协议兼容或通用攻击检测。
- **配置与运维**：Raft 复制设备和策略等状态，不复制 TCP 会话。Operator 逐成员扩缩容，保留 PVC 并隔离退役身份。[历史验收](operator/SCALING_ACCEPTANCE_20261009.md)覆盖单节点 minikube 上的 3→5→3，不证明跨宿主机高可用。
