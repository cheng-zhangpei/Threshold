# 独立控制面原型（单集群、单副本）

业务字节仍由本机代理直接发往网关。控制面分两个端口，只共享进程和服务端证书。

| 配置段 | 来源与生效方式 |
| --- | --- |
| 节点发现 | Operator 的 -membership 和 -publish-endpoints 将 Ready voter 写入 status.membership.endpoints。Informer 只读一个 CR；客户端订阅全量快照。 |
| App 路由 | 可选管理口复用 SecurityProxy 的 GetApp、ListApps、UpsertApp、DeleteApp。每次先发现 Leader；透传管理员 Token 与版本，最终由网关验证和提交。 |
| Raft 成员、存储、工作负载 | 保留在 Operator，管理口不暴露 ClusterControl。 |
| 设备、Token 签发、其他策略 | 仍使用原有管理入口，本服务不代理。 |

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

静态 -gateway 与 -discovery 互斥。代理只为新连接等权轮询，选中后解析 IPv4；
不会迁移已有连接。无初始快照、收到空列表或超过 60 秒未收到快照时拒绝新连接。
每 20 秒重复最后的快照作为通道心跳；这不是上游新鲜度证明。Operator 或 K8s
断联时旧拓扑可能继续分发。订阅断线后抖动退避重建，首份快照重置版本基线。

## 可选 App 管理段

控制面启动时追加以下参数，管理端口仅对管理员开放，使用独立管理员客户端 CA：

```text
-admin-listen :9444 -admin-ca admins-ca.crt -gateway-ca gateway-ca.crt
-gateway-name threshold-client.threshold-system.svc.cluster.local
-peers threshold-0.threshold-peer:50051,threshold-1.threshold-peer:50051,threshold-2.threshold-peer:50051
```

示例假设控制面和网关同命名空间。上游需要支持服务端 TLS + 管理员 Token。
可信管理地址独立维护，扩容后须包含所有可能当选的节点。用已有有效 Token 的
adminctl 连接管理口，先读版本再写；登录和 Token 签发仍走原网关。超时后先读回
核实，不自动重放。不要同时用 CR runtimePolicy 和管理口管理同一 App，否则
Operator 会把它恢复为声明值。管理口未替换原有的 Operator 策略协调器。
