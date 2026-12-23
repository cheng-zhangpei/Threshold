# 独立控制面原型（单集群、单副本）

## 透明客户端使用 Delta ADS

先升级控制面，再给已有的 threshold-transparent 动态发现命令追加
`-discovery-protocol delta-ads`。旧客户端和默认值 `watch` 保持原有全量推送。
两种协议共用 9443、mTLS、连接上限与订阅配额，管理口 9444 不参与。
选择 ADS 后不会自动回退，回滚时先将客户端改回 watch 再降级控制面。

这里使用标准 v3 DeltaAggregatedResources 双向流与 Threshold 自定义资源，
不是 Envoy EDS，也不支持 SotW、按名称筛选或运行策略下发。每个客户端在同一条流上分别
显式订阅两种类型的 `*`，资源名均为 `gateway/<member_id>`：

- `threshold.GatewayEndpoint`：成员 ID 与业务地址，不含负载。
- `threshold.GatewayLoadSample`：采样及对应端点版本。只有匹配已发布端点的样本参与打分。

每种类型只保留一个待确认批次。整批校验成功后更新缓存并 ACK；NACK 保留上次版本，
同一流不会立即重发相同的被拒版本。重连时客户端上报已有版本，服务端补发增删改。
首次空响应表示当前没有差异；移除全部资源必须显式列出 removed_resources。
每 20 秒发送拓扑确认（无变化时为空增量），一分钟没有合法拓扑响应则重连，旧视图到期后停止新选址。
负载仍按原采样时间独立过期。ADS 不改变 Raft 成员资格、应用策略或存量连接。

## 由 Operator 部署（可选）

现有业务 Operator 保持 -membership -publish-endpoints。另用同一 Operator 镜像
运行一份 -control-plane-only 实例，只管理控制面 Deployment 和 ClusterIP，
不挂管理员 Token，不参与 Raft 变更。两种模式不能同时传给同一个进程。
仅允许可信管理员修改 CR 和镜像；创建 Deployment 属高权限操作。

以下在仓库根目录操作，示例集群 threshold-system/threshold。先构建当前源码镜像；
本地标签须导入 minikube，其他环境替换为可拉取的固定镜像。

```sh
docker build -f operator/Dockerfile -t threshold-operator:local .
docker build -f operator/Dockerfile.controlplane -t threshold-controlplane:local .
minikube image load threshold-operator:local
minikube image load threshold-controlplane:local
kubectl apply -f operator/config/crd/threshold.io_thresholdclusters.yaml
# 仅安装 discovery.yaml 前三个对象（只读 SA/Role/RoleBinding），不要再创建手动部署。
awk '/^---/{n++} n<3' operator/config/discovery.yaml | kubectl apply -f -
kubectl apply -f operator/config/install/controlplane-controller.yaml
```

每个 CR 需预建同命名空间的 <CR名>-discovery 身份，Role 的 resourceNames 限本 CR。
准备专用 Secret threshold-control-tls：tls.crt、tls.key、ca.crt（订阅客户端 CA）；
服务端 SAN 覆盖 threshold-control.threshold-system.svc。开启管理需独立 admin-ca.crt，
管理或采集还需要 gateway-ca.crt。只挂公有 CA 证书，不挂 CA 私钥。网关证书须覆盖
threshold-client.threshold-system.svc.cluster.local。证书轮换需受控重启。

```sh
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"controlPlane":{"image":"threshold-controlplane:local","tlsSecretName":"threshold-control-tls","management":true,"observeLoad":true}}}'
kubectl -n threshold-system get deployment,service threshold-control
kubectl -n threshold-system rollout status deployment/threshold-control
```

默认只开 9443；management=true 加 9444。enabled=false 或移除 controlPlane 后
副本降为 0，保留 Service；删除父对象依赖 Kubernetes 垃圾回收。部署使用 Recreate，
变更模板会短暂断开订阅；TCP Ready 不证明上游可用，另验 Watch 和 runtime-status。
自动模式以 CR 身份构造 0–8 号可信 DNS，按 status.membership.endpoints 选取可用
voter 并核对 ID；拓扑变化不滚动 Deployment。无已发布 Leader 时管理请求不可用，
不能用来引导新集群。下文手工 -peers 是兼容的另一种安装方式。

minikube 验收：使用当前编译的 Linux 二进制和临时镜像，自动创建后订阅到三个成员，
管理口读回版本 11；删除两项子资源后重建并再次通过；关闭、开启、再关闭管理口，
验证 Service 端口变化；移除声明后副本为 0。未在本轮进行真实扩缩容或跨节点测试。

业务字节仍由本机代理直接发往网关。控制面分两个端口，只共享进程和服务端证书。

| 配置段 | 来源与生效方式 |
| --- | --- |
| 节点发现 | Operator 的 -membership 和 -publish-endpoints 将 Ready voter 写入 status.membership.endpoints。Informer 只读一个 CR；客户端订阅全量快照。 |
| App 路由 | GetApp、ListApps、UpsertApp、DeleteApp。按 CR 中的 App ID 分配写权限。 |
| Runtime 策略 | GetSecurityRuntimeStatus、ReloadSecurityRuntime。通过整份 security_runtime 发布跨应用白名单、字段过滤、semantic_parsers 等。 |
| 设备与认证 | RegisterDevice、UnregisterDevice、ListDevices、SetDeviceAuthMode、GetDeviceAuthMode、ListDeviceAuthModes。沿用网关的设备版本语义。 |
| 跨应用授权 | IssueCrossAppToken 依照当前规则签发，不修改配置。 |
| Raft 成员、存储、工作负载 | 保留在 Operator，管理口不暴露 ClusterControl。 |
| 管理员初始化、登录、进程级配置重载 | 保留原网关入口；不开放任意配置文件路径。 |

## 运行

先安装支持 endpoints 的 CRD 和启用上述参数的新版 Operator。为独立控制面分配
只读 ThresholdCluster 的 list/watch 权限。控制面不读取 Kubernetes Secret；
挂载证书文件即可。示例在集群内运行，客户端必须能解析并访问 Pod 的业务 DNS。
从仓库根目录构建（Linux）：

```sh
go -C operator build -o /tmp/threshold-controlplane ./cmd/controlplane
go build -o /tmp/threshold-transparent ./cmd/threshold-transparent
/tmp/threshold-controlplane -namespace threshold-system -cluster threshold \
  -listen :9443 -cert cp.crt -key cp.key -client-ca devices-ca.crt
```

通过自建 Service 暴露 9443，证书 SAN 覆盖其 DNS。单进程绑定一个集群，
所有通过订阅 CA 验证的设备均能读取该集群的拓扑，不按设备细分授权。
需隔离不同信任域的 CA。代理沿用设备 mTLS，ca.pem 须信任两个服务端：

```sh
/tmp/threshold-transparent -scope client/intercept/iptables/scope.example.yaml \
  -discovery cp.threshold-system.svc:9443 -discovery-name cp.threshold-system.svc \
  -server-name threshold-client.threshold-system.svc.cluster.local \
  -ca ca.pem -cert device.crt -key device.key
```

静态 -gateway 与 -discovery 互斥。透明代理对新连接默认按资源压力随机二选一，选中后解析 IPv4；
不会迁移已有连接。无初始快照、收到空列表或超过 60 秒未收到快照时拒绝新连接。
每 20 秒重复最后的快照作为通道心跳；这不是上游新鲜度证明。Operator 或 K8s
断联时旧拓扑可能继续分发。订阅断线后抖动退避重建，首份快照重置版本基线。

## Discovery 连接和订阅预算

以下启动参数仅作用于发现端口，按控制面实例计算。修改后需重启控制面。

| 参数 | 默认值 | 作用 |
| --- | --- | --- |
| `-discovery-keepalive-time` | 60s | 未收到对端数据时发送 HTTP/2 PING，最小 1s |
| `-discovery-keepalive-timeout` | 10s | 探测后仍未收到响应则关闭传输连接，取消其 Watch |
| `-discovery-max-connections` | 1024 | 含 TLS 握手中的已接收 TCP 连接，满额暂停 Accept，新连接可能暂留内核队列 |
| `-discovery-max-subscriptions` | 1024 | 所有连接共享的 Watch 数，满额返回 ResourceExhausted |

每条 HTTP/2 连接另限 8 个并发流。Watch 结束即释放订阅名额，TCP 关闭才释放
连接名额。Keepalive 判断传输层可达性，不会踢掉仍正常响应 PING 的空闲客户端。

## 可选负载观测与资源感知 P2C

给独立控制面追加以下参数，不需要打开管理端口。示例上游使用服务端 TLS，
仅适用于信任域内的管理网络。GetStatus 不要求管理员 Token；不要将该接口
作为公网监控入口。升级 Server 后，调用者显式指定 include_load 才会返回汇总值。

```text
-observe-load -gateway-ca /tls/ca.crt -gateway-name threshold-client.threshold-system.svc.cluster.local
-peers threshold-0.threshold-peer.threshold-system.svc:50051,threshold-1.threshold-peer.threshold-system.svc:50051,threshold-2.threshold-peer.threshold-system.svc:50051
```

peers 的主机名必须与 Operator 发布的业务入口主机名一致，端口使用管理端口。
可预配未来的扩容节点。未配置、查询失败、成员 ID 不符或旧 Server 不提供指标时，
该成员负载未知，仍可参与本地选址。每 5 秒并行查询，单轮预算 2 秒；
开启观测后，拓扑更新还会立即唤醒采集器，不等下一次定时器。

### 拓扑优先与版本边界

先更新 CRD，再更新 Operator、控制面和动态客户端。Operator 在同一次 status
写入中发布 membership.endpoints、topologyVersion（同一 CR UID 下的入口版本）
和 endpointConfVersion（发布时观察到的 Raft 成员配置索引，仅用于诊断）。
Pod Ready 或退役意图可以改变入口而不改变成员索引。旧 CR 没有版本时仍按名单比较。

控制面看见新拓扑就先撤回旧样本、发布新名单、取消上一轮 RPC。突发更新合并成一次
唤醒，采集器重读最新名单。合并时核对本地拓扑代次和采样轮次；过期批次直接丢弃。
Hub 的 Revision 只在进程内排序，订阅者最多暂存一份完整快照。ADS 仍按资源求差，
客户端同时检查响应的 epoch:拓扑代次和样本的端点版本。此约束仅针对已经观察到的
入口，不消除 Kubernetes 事件传播延迟，也不保证各节点的指标在同一瞬间采集。

只统计 TCP Listener：capacity 是准入上限，occupied 包含握手中与空闲连接。
active_10s 是当前秒和过去九个整秒内有活动且尚未关闭的连接数；
Stream 按任一方向成功转发非空数据计，Legacy 按收到非空请求帧计。
不是吞吐量，也不反映 CPU。客户端通过 Discovery.Load(memberID) 读取，
按控制面采样时间 15 秒过期，要求两端时钟同步。样本与拓扑同流推送，
不改变拓扑版本，不写入 Raft 或 Kubernetes。

Server 每 5 秒按实际经过时间计算上一窗口双向业务字节合计速率（B/s）。
Stream 计完整写出的载荷；Legacy 计成功操作的请求和完整写出的响应。
不包含 TLS、协议头或 Mode2。首次窗口结束前速率为 0。
Server 的 `direct_connect.bandwidth_bytes_per_second` 是同口径的参考预算，
不是限速值。默认 0 表示忽略流量压力，仍采集字节速率。

透明代理使用 `-gateway-policy resource-p2c` 时，对每个有效样本计算：

    extra = Pending + max(0, Open - OpenAtSample)
    conn = (Active10s + 0.2 * (Occupied - Active10s) + extra) / Capacity
    pressure = max(conn, bytes_per_second / bandwidth_bytes_per_second)

接收新采样时记录本机 Open；心跳不重置。若 Occupied + extra 已达到容量，
先剔除该成员。没有候选则拒绝本次建连。随机抽两个不同候选，压力低者优先，
平局随机。任一候选样本未知则对这两个候选改比本机 Pending + Open。
本地增量只是近似，不代表全局预留，也不补偿其他 Client 的并发操作。
0.2 是初始实验系数。此策略不使用建连延迟。

## 可选业务管理段

控制面启动时追加以下参数，管理端口仅对管理员开放，使用独立管理员客户端 CA：

```text
-admin-listen :9444 -admin-ca admins-ca.crt -gateway-ca gateway-ca.crt
-gateway-name threshold-client.threshold-system.svc.cluster.local
-peers threshold-0.threshold-peer:50051,threshold-1.threshold-peer:50051,threshold-2.threshold-peer:50051
```

示例假设控制面和网关同命名空间。上游需要支持服务端 TLS + 管理员 Token。
可信管理地址独立维护，扩容后须包含所有可能当选的节点。用已有有效 Token 的
adminctl 连接管理口，先读版本再写；登录和 Token 签发仍走原网关。超时后先读回
核实，不自动重放。控制面每次调用重新发现 Leader，网关负责验证 Token、提交及发布。

**写入归属**：控制面写 App 前按名称实时 LIST 指定 CR，复用 Operator 的
Desired 解析。spec.runtime.apps 中的 present 和 absent 均占用对应 ID；
对这些 ID 的管理口写入返回 FailedPrecondition。其他 ID 可单独增删改。
只要有任何托管 ID，就拒绝整份 Runtime 替换。CR 不可读、正在删除或声明无效时
不放行这两类写入。设备与认证模式不归此 CR 管理。

交接时先暂停该 App 的管理操作，移除 CR 中的声明（不等于 absent），确认旧协调请求
结束后读最新版本再写。反向交接先停止管理口写入，再提交声明，确认
status.runtimePolicy.observedGeneration 与当前 generation 一致且状态为 LeaderVerified。
CR 检查与 Raft 提交没有跨系统事务；直接调用网关管理口也不受这个检查约束。
部署时限制原网关管理入口的访问范围。

管理员使用管理端口专用 mTLS 客户端证书与已有 Token。示例（替换 DNS 和版本号）：

```sh
adminctl runtime-status -server cp.threshold-system.svc:9444
adminctl app list -server cp.threshold-system.svc:9444
adminctl reload -server cp.threshold-system.svc:9444 -config ./reviewed.yaml -expected-version 11
```

reload 提交本地文件内容，必须是经过核对的完整 security_runtime，不是合并补丁。
不能用旧启动配置直接覆盖在线更新。App 与 Runtime 共用全局配置版本；
冲突时先读回、合并，再提交。成功响应不代表所有副本已发布，可逐台核对版本和摘要。
示例 discovery.yaml 默认只部署发现口；启用管理时另挂管理员 CA、网关 CA，
并通过受限的内部 Service 暴露 9444。不要向设备订阅客户端分发管理员凭据。
