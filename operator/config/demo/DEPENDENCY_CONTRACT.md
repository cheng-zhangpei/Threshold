# Threshold demo 依赖挂载约定（2026-10-08）

依据当前 resources.Build、BuildWithBootstrap/configureNode 和已发布 Operator 镜像对应实现整理。本文件是公开约定，不含凭据，不是可 apply 的工作负载，也不授权开启 -apply 或修改宿主机安全配置。

## 身份、进程与卷

CR 为 threshold-system/threshold。业务 Pod 为 threshold-0、threshold-1、threshold-2。Server UID=10001、GID=10001、runAsNonRoot=true、fsGroup=10001；工作目录 /var/lib/threshold。根文件系统只读、禁止提权、capabilities drop ALL、不挂载 Kubernetes ServiceAccount Token。不要把 Operator 自身需要挂载 Token 的策略与 Server 混用。

| 路径 | 来源 | 行为 |
| --- | --- | --- |
| /var/lib/threshold/data | data-<PodName> 独立 PVC | 每节点可写数据；BoltDB/WAL/Raft 不共享 |
| /var/lib/threshold/log | emptyDir | 可写临时日志，不持久化，不参与共识 |
| /etc/threshold | Operator 生成的 threshold-config ConfigMap | 只读；三份节点 YAML 和 router_rules.yaml |
| /var/lib/threshold/data/certs | threshold-tls Secret 的 <PodName> 子目录 | 只读 subPathExpr=$(POD_NAME) |
| /var/lib/threshold/data/ca | threshold-tls Secret 的 ca.crt 投影 | 只读业务 CA |

启动参数为 `-config /etc/threshold/$(POD_NAME).yaml`，POD_NAME 从 metadata.name 注入。节点 YAML 中数据库、WAL、Raft 目录依次为 ./data/fingerprint.db、./data/wal、./data/raft。画像配置保留 ./data/portrait.db，本轮画像关闭。PVC 的 fsGroup 是否实际落实取决于卷驱动；必须在实际节点检查读写，不能保证仅设置 fsGroup 就必然可写，不用 chmod 777 补救。

## TLS Secret：键到文件的精确映射

threshold-tls 是同命名空间的 Secret。N 分别为 0、1、2：

| Secret 键 | 对应节点容器中的文件 |
| --- | --- |
| threshold-N.server.crt | /var/lib/threshold/data/certs/server.crt |
| threshold-N.server.key | /var/lib/threshold/data/certs/server.key |
| threshold-N.peer.crt | /var/lib/threshold/data/certs/peer.crt |
| threshold-N.peer.key | /var/lib/threshold/data/certs/peer.key |
| peer-ca.crt | /var/lib/threshold/data/certs/peer-ca.crt（为各节点分别投影） |
| ca.crt | /var/lib/threshold/data/ca/ca.crt |

共 14 个 Secret 键，不包含任何 CA 私钥。投影先构造 threshold-N 目录，容器通过自身 PodName 选对应目录。Secret defaultMode=0440；fsGroup=10001 用于允许组读取。最终 ownership/mode 和读取能力仍应实测，不能宣称每个文件的 UID 就是 10001。ConfigMap 未显式设置 defaultMode，使用 Kubernetes 默认 0644，挂载本身只读。

所有节点材料在一个 Secret 里，底层卷投影包含全部节点的文件；subPath 选择只是容器路径组织，不是独立秘密信任域。Secret 更新不会自动刷新已存在的证书 subPath 挂载；轮换需要后续受控重建，不在本轮实现。

## 随机密钥

threshold-credentials 包含 THRESHOLD_MASTER_SECRET、THRESHOLD_RAFT_SECRET 两个键，通过 secretKeyRef 注入同名环境变量，不作为文件挂载，不使用明文 ConfigMap。三个节点共享同一个 master secret 和同一个 Raft secret，两种用途必须使用独立随机值。Raft secret 至少 32 字节；可各生成 32 随机字节的 hex 字符串（64 ASCII 字节），不输出随机值，不在命令行参数中传密钥。

环境变量启动时注入，不因修改 Secret 自动轮换。Operator 不 GET Secret 内容，缺对象/缺键由 kubelet 阻止挂载或启动，完整证书/认证内容由 Server 校验；并不表示 Operator 已验证了 Secret 安全性。

## TLS 身份名称

本 demo 的集群内业务 TLS 名称确定为：`threshold-client.threshold-system.svc.cluster.local`。三个业务叶子证书由业务 CA 签发，具有 serverAuth EKU，SAN 均应含该完整名称；建议同时含 threshold-client、threshold-client.threshold-system（方便集群内按短名连接）。每节点业务私钥独立。

Raft peer 必须 mTLS，不能随业务动态密钥配置关闭。每节点 peer 叶子证书有 serverAuth/clientAuth 两种 EKU，SAN 包含 `threshold-N.threshold-peer` 和 `threshold-N.threshold-peer.threshold-system.svc.cluster.local`；由 peer CA 签发，每节点独立私钥。实际 peer 地址为 threshold-N.threshold-peer:7001，必须匹配短 SAN。

现有 adminctl 没有独立 server-name 命令参数，Mode3 Hook 根据 proxy_host 校验证书 DNS/IP，不能把所有客户端视为支持 SNI/校验名称独立覆盖。第一轮优先在集群内按完整 Service DNS 做 TLS 测试。外部按 VM IP 连接时需 IP SAN；若保留上述 DNS 名称，则客户端需要能将该名称解析到实际外部入口、并以该名称连接。DNS/hosts 变更和外部入口另行确认，本轮不改客户端，不自动修改 hosts，不跳过 TLS 校验。

## 真实后端与 Target

后端约定 Service threshold-system/threshold-demo-backend，port=8080。当前配置仅声明完整 DNS:8080。依赖阶段需验证 Service endpoint、DNS 及真实响应；服务本身不存在时不能声称配置可连通。后续 Mode3 LD_PRELOAD 若携带 IP:8080 Target，应将真实 ClusterIP:8080 加入同 App 的 backends，不能通过宽 CIDR 放行解决。

## swap 风险与停止点

根据虚拟机只读报告，宿主机 swap 已启用且不支持 tmpfs noswap，不能保证内存 Secret 卷不会交换到磁盘。Kubelet NoSwap 对工作负载的限制不等价于整个宿主机及 Secret 内存卷都不会交换；Docker minikube 节点与宿主机共享内核，需一起评估。

不要自动执行 swapoff、删除 swap 文件、关闭安全防护或修改 kubelet 参数。先让用户选择：仅用独立的一次性 demo 密钥接受已说明的残余风险，或先评估并修复宿主机 swap 保护。即便关闭 swap，也不代表 etcd 的 Secret 存储已加密或此前交换的数据已清除；这些都未验证。无论选择哪条，不能使用或复制真实业务私钥。

本轮可以只读核对约定、TLS 名称和后端计划，等待用户确认。未确认风险前不生成或提交业务密钥；依赖验收前不启用 -apply、不创建业务 StatefulSet、不变更 Raft 成员。

依据：[Kubernetes Linux 节点 Secret 防护](https://kubernetes.io/docs/concepts/security/linux-security/)、[Swap 管理](https://kubernetes.io/docs/concepts/cluster-administration/swap-memory-management/)。本文件记录公开风险边界，不是对当前节点泄漏或加密状态的诊断结论。
