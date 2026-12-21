# 真实集群发现与扩缩容验收

2026-12-21，单节点 minikube，Linux amd64。Server、Operator、Controlplane 使用
`chengzhangpei/threshold-{server,operator,controlplane}:discovery-20261221-1`。
升级已有三节点集群，Operator 开启 -membership 与 -publish-endpoints；
[发现服务示例](../operator/config/discovery.yaml)只读 threshold-system/threshold，
管理口未启用。订阅客户端以 mTLS 连接 threshold-discovery.threshold-system.svc.cluster.local:9443。

同一测试进程持续运行 gateway.Discovery.Run。每次用本地 TCP 连接调用
transparent.Client.Forward，目标为 demo 后端 Service 的 IPv4:8080。
只修改 ThresholdCluster.spec.replicas，先 5 再 3，不指定客户端要访问的节点。
以网关 TLS 证书区分实际接入节点，并在两个新增 Pod 上核对测试设备的会话日志。
成功标准为 HTTP 200、正文 threshold-demo-backend-ok 和双向转发正常结束。

| 快照版本 | Raft 成员 ID（可选入口） | 成功请求 | 按 Pod 序号 0/1/2/3/4 统计 |
|---|---|---:|---|
| 1 | 1,2,3 | 19 | 7/6/6/0/0 |
| 2 | 1,2,3,8 | 12 | 3/3/3/3/0 |
| 3 | 1,2,3,8,9 | 14 | 2/3/3/3/3 |
| 4 | 1,2,3,8 | 11 | 2/3/3/3/0 |
| 5 | 1,2,3 | 25 | 8/8/9/0/0 |

本轮 81/81。Leader 返回的成员配置版本为 85 → 101 → 103（起始、五成员、结束）。
最终 3/3 Ready，8、9 已退役，五份 PVC 仍为 Bound。测试身份已撤销。

第一次用挂载的测试程序访问集群 DNS 出现 permission denied，未进入验收；
改为容器镜像运行同一程序后完成上述测试。未修改宿主机防护。
本次覆盖服务发现和新连接选址，不覆盖 iptables 规则、既有连接迁移、跨宿主机容灾或压力测试。
