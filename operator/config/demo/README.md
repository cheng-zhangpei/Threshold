# 三节点 demo：先提交声明，保持观察模式

这轮只有两份输入声明，不是完整部署包。不需要源码或本地编译；既有 observe-only Operator 应已完成 cache synced。包不包含证书、密钥、真实后端、开启 -apply 的 Deployment 或客户端。CR 中三副本指业务网关，不是 Operator 副本数。

## 本轮可以做什么

解压后先运行 `sha256sum -c SHA256SUMS.txt` 校验传输。确认 context/minikube 节点健康，核对既有 Operator 的实际参数仍为 `-in-cluster -namespace $(POD_NAMESPACE)`，没有 -apply，日志显示 mode=observe-only。

检查 threshold-system 中是否已经有 threshold-bootstrap ConfigMap 或 threshold CR；若存在但不是本轮验证所用对象，先停止并反馈，不能覆盖已有业务配置。

```bash
kubectl --context=minikube -n threshold-system get configmap threshold-bootstrap
kubectl --context=minikube -n threshold-system get thresholdcluster threshold
kubectl --context=minikube -n threshold-system get deployment threshold-operator -o jsonpath='{.spec.template.spec.containers[0].args}'
kubectl --context=minikube -n threshold-system logs deployment/threshold-operator --tail=100
```

前两条首次 NotFound 属正常。确认观察模式和资源无冲突后：

```bash
kubectl --context=minikube apply --dry-run=server -f 01-bootstrap-configmap.yaml
kubectl --context=minikube apply --dry-run=server -f 02-thresholdcluster.yaml
kubectl --context=minikube apply -f 01-bootstrap-configmap.yaml
kubectl --context=minikube apply -f 02-thresholdcluster.yaml
kubectl --context=minikube -n threshold-system get thresholdcluster threshold
kubectl --context=minikube -n threshold-system logs deployment/threshold-operator --tail=100
kubectl --context=minikube -n threshold-system get statefulsets,pvc
```

验收日志应出现 `observed cluster: key=threshold-system/threshold ... action=none`；generation/resource_version 由 API Server 决定，不要求具体值。不能仅凭日志中没有 resources ensured 就证明没有写入，需要同时核对模式、实际参数和资源列表。应没有因本 CR 新创建的 StatefulSet、PVC 或 threshold-config 派生配置；如此前已经存在业务资源，先说明其归属，不自动删除。

**本轮到此停止。** 没有 Secret 或真实后端也能提交 CR，因为 schema 校验引用名称而不校验被引用对象是否存在；观察模式不会执行 Prepare/Ensure。提交成功只证明 CRD admission 和 informer 观察路径，不证明三节点配置、证书、存储或业务连通性已在集群中验证。

## 开启写入前必须准备（这轮不要执行）

公共配置中约定真实后端 Service 为 `threshold-demo-backend`，命名空间 threshold-system，端口 8080；需要后续创建实际后端并从集群内验证 DNS、Service endpoint 与真实业务响应。若使用别的地址，应先修改公共配置并 review。不能通过添加 0.0.0.0/0 或整个 Service 网段来绕过目标匹配。

Stream 的请求 Target 是地址字符串，当前按声明 backend 精确匹配（未配置 subnet）；域名和该域名解析出的 IP 不是同一个字符串。Mode2/自定义握手可传入上述完整 DNS:端口；LD_PRELOAD Mode3 的 Target 往往是应用连接的 IP:端口，后续需将真实测试 Service 的 ClusterIP:8080 也作为本 App 的显式 backend 加入。先确定测试方式和真实地址，再开启 -apply，不声称配置一个域名就自动完成 IP 授权。

需要在虚拟机本地准备 `threshold-tls` Secret，包含这些键：

- threshold-0.server.crt、threshold-0.server.key、threshold-0.peer.crt、threshold-0.peer.key。
- threshold-1.server.crt、threshold-1.server.key、threshold-1.peer.crt、threshold-1.peer.key。
- threshold-2.server.crt、threshold-2.server.key、threshold-2.peer.crt、threshold-2.peer.key。
- ca.crt（业务 CA 公共证书）、peer-ca.crt（Raft CA 公共证书）。

节点 peer 证书由 peer CA 签发，须含 serverAuth 和 clientAuth EKU。SAN 至少包含该节点的短地址 `threshold-N.threshold-peer`，与 Operator 实际生成的 peer 地址一致；可同时加入 `threshold-N.threshold-peer.threshold-system.svc.cluster.local`。每节点独立私钥，peer CA 私钥不上传到 Secret。业务叶子证书应含 serverAuth；集群内校验名称确定为 threshold-client.threshold-system.svc.cluster.local。外部按 VM IP 校验需对应 IP SAN，现有客户端没有统一的 server-name 独立配置开关，不能承诺简单设置该参数就可用。完整挂载与名称约定见 DEPENDENCY_CONTRACT.md；外部入口未确定前不要盲目签发证书，不使用跳过 TLS 校验补救。

同命名空间还需 `threshold-credentials` Secret，键为 THRESHOLD_MASTER_SECRET 和 THRESHOLD_RAFT_SECRET。使用两个独立的加密安全随机值，Raft secret 至少 32 字节；可以各生成 32 随机字节的十六进制字符串（64 个 ASCII 字节）。动态密钥客户端使用与 Server 一致的 master secret，三个节点使用同一个 Raft secret；密钥仅通过受保护文件/Secret 传递，不打印到聊天、日志、命令参数或明文配置，也不提交到版本库。

首次三节点还需实际 PVC 供卷验证（standard 不支持扩容），独立数据库/WAL 卷权限检查、初始管理员/设备注册、严格安全模式下的 Raft 多数派就绪和两种业务入口测试。portrait 此轮关闭，外部 RuntimePlugin 此轮不配置，不代表生产画像和插件能力已在 Kubernetes 验证。

下一轮经用户明确确认，才准备这些依赖并调整 Operator Deployment 加入 -apply。不要增加 Operator 副本、修改业务 replicas、执行 Raft ConfChange、重用旧数据卷或自动重启已有业务节点。
