# 配置与部署指南

> 版本边界：本指南的编号 manifests 命令面向生成后的交付包，历史配套为 Operator 20261009-control-v4 / Server 20261009-control-v2。当前源码部署入口见[中文](../../doc/USAGE.zh-CN.md) / [English](../../doc/USAGE.en.md)。不要将新版 adminctl/Operator 与旧 Server 混用执行成员变更；旧打包脚本不自动生成最新配套版本。下文新增缓存权限说明只适用于新版源码。

> 2026-12-09 源码新增缩容 Leader 转移、PVC UID 绑定和 CR status 退役日志。必须先暂停成员运维并升级所有 Server，再更新 CRD，最后升级 Operator；旧镜像/旧 ZIP 不包含此次能力。不要清空 `status.membership.retirement` 或 `volumes` 绕过异常；当前只保留卷，不自动删卷或换卷。详见 [设计与 review 路径](../SCALING_REVIEW.md)及[本地验证边界](../RETIREMENT_TEST_REPORT_20261209.md)。

　　本指南用于新装一个 `threshold-system/threshold` 集群；初始三个 voter，随后可逐步扩到五个。集群名、命名空间、证书 SAN、挂载路径和 Token 目录相互关联，初次使用请保留这两个名称。使用任意自己的业务后端替换 demo 后端即可，不需要手填 Pod IP、Raft ID 或各节点 YAML。

## 1. 启动需要哪些东西

| 依赖 | 用途与需要准备的内容 |
| --- | --- |
| Kubernetes 与 kubectl | 本轮实测 Kubernetes 1.34.0；操作端需能访问 API，节点 Ready。安装者可创建 CRD、命名空间、Role/RoleBinding、Deployment、Secret 和 CR。其他版本未做兼容矩阵。 |
| Linux/amd64 节点 | 两个已验证镜像的目标平台。单节点可以运行三/五 Pod，但没有宿主机级故障容错。 |
| 镜像访问 | Operator/Server 使用固定 digest。Docker Hub 不可达时先安全导入相同镜像，确认节点运行时可见；不能随意用 latest 代替。 |
| StorageClass | 每节点独立 2Gi PVC。本轮 minikube 使用 standard；其他集群改 06 的 storageClassName。必须支持实际供卷与 UID/GID 10001 读写，不能多个 Pod 共用 BoltDB/WAL 卷。 |
| 集群网络 | Pod DNS 可解析、彼此可连接 7001/TCP；业务 50051/8443；kubelet 可访问健康端口 7002。NetworkPolicy/防火墙不能把 peer 通信挡住。 |
| 业务 CA、peer CA 与叶子证书 | 三节点至少 14 个 Secret 键；预备五节点为 22 个。叶子私钥互相独立；CA 私钥仅保留在本地受保护目录。 |
| 两个独立随机密钥 | 动态设备认证用 THRESHOLD_MASTER_SECRET，共识传输用 THRESHOLD_RAFT_SECRET；不能用同一个值。所有成员分别共享这两种用途的值。 |
| 公共配置 ConfigMap | server.yaml 控制启动安全参数；router_rules.yaml 是路由规则输入。Operator 派生节点配置。 |
| 管理员与 Operator Token | 网关启动之后通过真实 Leader 初始化/登录。Operator Token 通过独立 Secret 只读挂载，不写在 CR、公开 YAML 或交付包。 |
| 真实业务后端 | 必须能从 Pod 到达。包内 04 是可选 HTTP 测试后端，响应 marker；它不是生产业务部署方案。 |

　　前置检查：`kubectl config current-context`、`kubectl get --raw=/readyz`、`kubectl get nodes`、`kubectl get storageclass`。检查现有同名资源与旧 PVC；不能对已有集群照抄首次初始化流程。不要用关闭全部安全防护、跳过 TLS、chmod 777 或删除 PVC 掩盖故障。

## 2. 文件与安装顺序

　　以下命令在解压后的包根目录执行，使用 Bash/Linux/WSL。校验 `sha256sum -c SHA256SUMS.txt`。镜像文件不在 ZIP 内；bin/adminctl 是 Linux/amd64 静态管理客户端，不是 Windows 程序。

### 2.1 安装契约和命名空间权限

```bash
kubectl apply -f manifests/00-namespace.yaml
kubectl apply -f manifests/01-crd.yaml
kubectl wait --for=condition=Established crd/thresholdclusters.threshold.io --timeout=60s
kubectl apply -f manifests/02-rbac.yaml
```

　　Operator 的 Role 限定 threshold-system：CR get/list/watch、status patch，Pod/PVC get/list/watch，ConfigMap/Service/StatefulSet get/list/watch/create/patch，Secret 仅 get。不授予 Secret list/watch、Pod/PVC delete 或 Node 权限。业务 Pod 不挂载 ServiceAccount Token；Operator 必须挂载自己的集群身份。安装 CRD 的管理员权限和 Operator 的运行权限是两回事。

　　启用 `-apply` 时，Operator 在消费队列前等待 CR、StatefulSet、Pod、Service、ConfigMap 和 PVC 初始缓存同步。子资源事件唤醒关联 CR，普通部署观察走缓存；关键写入前的 CR、卷身份、证书及投票权变更前的 Pod 就绪仍按需实时核对。升级时先应用新版 RBAC，再更新 Operator 镜像，否则新 Informer 无法完成同步。

### 2.2 生成一次性测试材料并创建 Secret

```bash
bash scripts/generate-demo-materials.sh .private/demo 5
bash scripts/create-demo-secrets.sh .private/demo 5
```

　　脚本要求 OpenSSL 3.x；默认预备五节点，不会连接集群生成材料，不打印密钥，不覆盖已有目录或同名 Secret。两个 CA 有效 90 天，叶子有效 30 天，适合本地测试而非长期生产 PKI。私钥目录权限由 umask 077 限制，严禁再把 .private 打包或提交到仓库。部分创建失败时保留现场核对，不直接重签一整套 CA 或删除现有对象。

| Secret | 必需键与行为 |
| --- | --- |
| threshold-tls | ca.crt、peer-ca.crt；各 ordinal N 的 threshold-N.server.crt/server.key/peer.crt/peer.key。节点目录只读挂到 ./data/certs，业务 CA 挂到 ./data/ca/ca.crt。 |
| threshold-credentials | THRESHOLD_MASTER_SECRET、THRESHOLD_RAFT_SECRET。secretKeyRef 注入环境变量，启动后修改 Secret 不会替换进程中的旧值。 |
| threshold-operator-control | 后续创建，只有 ca.crt 和 token。挂到 /etc/threshold-control/threshold-system/threshold，模式 0440、fsGroup 10001；管理连接经 CA 和服务名验证。 |

　　Server 证书覆盖业务 Service 完整 DNS；本包生成的 demo 叶子额外包含具体 Pod DNS 和 localhost，方便逐 Pod 状态检查和本机临时端口转发。Peer 证书包含短名 `threshold-N.threshold-peer` 与完整 DNS，并有 serverAuth/clientAuth；peer mTLS 不因为业务使用动态密钥而关闭。原有测试集群证书不一定包含 localhost/Pod DNS，不能直接套用下面的 local adminctl 访问方式，更不能跳过校验。

　　当前所有节点材料在同一 Secret；subPath 只是目录组织，不是独立 Secret 信任域。Secret 的 subPath 更新不会刷新已有证书挂载。etcd Secret 加密、节点 swap、磁盘加密与备份保护需要环境管理员单独确认，本包不会修改它们。

### 2.3 公共配置、可选后端和初始三节点

```bash
# demo 可选；换成真实业务时先改 03 的 App/backend。
kubectl apply -f manifests/04-demo-backend.yaml
kubectl -n threshold-system rollout status deployment/threshold-demo-backend --timeout=180s
kubectl apply -f manifests/03-bootstrap-configmap.yaml
kubectl apply -f manifests/05-operator-bootstrap.yaml
kubectl -n threshold-system rollout status deployment/threshold-operator --timeout=180s
kubectl -n threshold-system logs deployment/threshold-operator --tail=30
kubectl apply -f manifests/06-thresholdcluster.yaml
kubectl -n threshold-system rollout status statefulset/threshold --timeout=300s
```

　　05 使用 -apply，但不启用运行中 App 或成员协调。它先创建三个节点、两个 Service、派生 ConfigMap 和独立 PVC，避免“需要管理员 Token 才能启动网关、但网关未启动无法初始化管理员”的循环。必须确认日志 cache synced，再检查三个业务 Pod/PVC。Pod Ready 不是完整业务验收；Operator 没有独立健康 HTTP 接口，不能虚构 HTTP 探针。

　　StatefulSet 为 Parallel（首次三个成员同时启动形成多数派）、OnDelete（不自动滚动升级）；PVC 默认缩容保留。NodePort 由 API 分配，不能照抄本机原来的 31747/30249。

### 2.4 找到 Leader，初始化管理员并准备 Token

　　先通过各 Pod 自带 adminctl 读取公开状态，比较 `id` 与 `leader`，选择相等的节点。下面 status 可逐 Pod TLS 连接，因为本包生成的业务叶子包含 Pod DNS。

```bash
for i in 0 1 2; do
  kubectl -n threshold-system exec "threshold-$i" -- /usr/local/bin/adminctl cluster status \
    -server "threshold-$i.threshold-peer.threshold-system.svc.cluster.local:50051"
done
```

　　开启一个独立终端，转发刚找到的 Leader；例如 Leader 是 threshold-1 才使用下行。不得把 threshold-0 永久当作 Leader，也不要通过业务 Service 随机把管理写操作交给 follower。

```bash
kubectl -n threshold-system port-forward pod/threshold-1 15051:50051
```

　　在另一个终端建立本地 adminctl 工作目录；adminctl 从当前工作目录读取 data/ca/ca.crt，并把登录 Token 保存为 data/admin.token。

```bash
mkdir -p admin/data/ca
chmod 700 admin admin/data
cp .private/demo/ca.crt admin/data/ca/ca.crt
chmod +x bin/adminctl
cd admin
```

　　在自己终端查看刚才 Leader 的启动日志，取得 One-time passcode（不要粘贴到聊天/报告）。首次初始化只做一次，已有管理员直接 login；失败时不能重置管理员或删除数据。交互输入避免密码进入命令历史，但 adminctl 当前仍通过参数收密码，命令参数可能被本机进程列表/Kubernetes exec 审计看到，因此在可信操作端运行，不开 set -x。

```bash
read -r -p 'Admin username: ' ADMIN_USER
read -r -s -p 'Admin password: ' ADMIN_PASS; printf '\n'
read -r -s -p 'One-time passcode: ' INIT_CODE; printf '\n'
../bin/adminctl init -server localhost:15051 -user "$ADMIN_USER" -pass "$ADMIN_PASS" -passcode "$INIT_CODE"
../bin/adminctl login -server localhost:15051 -user "$ADMIN_USER" -pass "$ADMIN_PASS" -ttl 24h
unset ADMIN_PASS INIT_CODE
cd ..
kubectl -n threshold-system create secret generic threshold-operator-control \
  --from-file=ca.crt=admin/data/ca/ca.crt --from-file=token=admin/data/admin.token
```

　　localhost 的 TLS 信任来自本包生成证书的显式 SAN，并未跳过 TLS。出现 not leader 时重新查 Leader、重建转发再 login。Token 会过期，Operator 不自动续期；续登录后用 `kubectl create secret ... --dry-run=client -o yaml | kubectl apply -f -` 更新自己的控制 Secret，管道不能落日志。不要上传密码、CA 私钥或 admin.token 的内容。

### 2.5 启用动态 App 与成员协调

```bash
kubectl apply -f manifests/07-operator-managed.yaml
kubectl -n threshold-system rollout status deployment/threshold-operator --timeout=180s
kubectl -n threshold-system logs deployment/threshold-operator --tail=40
kubectl -n threshold-system get thresholdcluster threshold -o jsonpath='{.status.membership.ids}'
```

　　07 仍是同一个单实例 Recreate Deployment，新增 -runtime-credentials 和 -membership；不是第二个 Operator。确认初始 checkpoint 为 `["1","2","3"]`，没有 Forbidden、认证失败或成员不匹配。没有 leader election，不能把 Operator 自己的 replicas 改成 2。

## 3. 用户配置会改变什么

### 3.1 ThresholdCluster：部署与拓扑

| 字段 | 具体作用和更新边界 |
| --- | --- |
| metadata.name/namespace | 决定资源名、Pod DNS、证书引用布局、Token 目录、Raft group 身份。不能把同名重建当作同一个集群；旧 PVC 绑定原 CR UID。 |
| spec.image | Server 固定镜像。更新后只改变 StatefulSet 模板，OnDelete 不重启旧 Pod；升级仍需管理员逐 Pod 验证，不是实时配置。 |
| spec.replicas | 目标 voter 数，3/5/7/9；实际测试过 3/5。开启成员协调后先 learner、追平、晋升，单次只增一个 Pod；缩容先 Raft remove 再减 Pod。不直接 scale StatefulSet 或使用 HPA。 |
| spec.configMapName | 引用公共输入；派生 threshold-config 是 Operator 输出，不直接手改。输入变化不代表已运行 Server 热加载。 |
| spec.tlsSecretName | 叶子材料与 CA 引用。扩容前核验证书，不自动签发，不自动轮换已有 Pod 的 subPath。 |
| spec.credentialsSecretName | 两个用途随机密钥的引用；修改值不自动替换现有 Pod 环境变量。未经设计的轮换会使新旧节点失配。 |
| spec.storage.size | 每个 Pod 的卷大小；不支持自动扩容/替换旧卷，不修改运行中 volumeClaimTemplates 绕过限制。 |
| spec.storage.storageClassName | standard 只适合有该类的集群；省略使用默认类，显式空字符串表示不指定 StorageClass。修改已有类不支持原地迁移。 |

### 3.2 server.yaml 与 router_rules.yaml：启动安全行为

| 本包模板字段 | 行为与权衡 |
| --- | --- |
| grpc.dynamic_key.enabled | Mode2 数据通道设备身份使用动态认证；gRPC 仍是服务端 TLS，不等于没有加密。共享 master 不在 YAML 明文配置。 |
| direct_connect.enabled / dynamic_key.enabled | 开启 Mode3 Listener 和动态设备认证，不能把 TLS 成功当作目标业务连接成功。 |
| rotation_seconds=60 / tolerance_buckets=1 | HMAC 时间桶轮换与容忍窗口，客户端/服务端需保持一致并保证时钟同步。扩大窗口提高漂移容忍但扩大重放暴露窗口，不能当作密钥保密机制。 |
| dial_timeout=5s | 限制等待目标连接的时间；过小误拒慢目标，过大占用会话预算。 |
| tls_handshake_timeout=5s | 防止握手长时间占用资源，不能代替应用层超时。 |
| max_conns=1000 | 本节点连接数量预算，不是集群全局计数，不是压测后的生产 sizing。 |
| max_payload_size=1048576 | 帧/Chunk 大小约束，过大增加单连接内存压力，过小可能拒绝合法流量。Chunk 不是一条完整业务操作。 |
| router.enabled=true | 启动路由能力，r2_config 由 Operator 指到挂载的 router_rules.yaml。模板中的 TCP/L0 规则不自动注册设备或开放任意 backend。 |
| dispatch.enabled=false | 本包不额外开启分流策略，避免首次部署增加未经这轮验证的路径。 |
| fingerprint.match_mode=standard | 已登记设备事实匹配；注册/撤销走控制面共识，不通过直接修改数据库文件完成。 |
| portrait.enable=false | 首次集群交付不默认开启画像，避免一次引入新异步拦截策略；引擎本身另有设计/测试报告，开启需独立行为验收。 |
| security_runtime.enabled=true | Base SR 是固定安全入口，不会因外部插件而绕过。 |
| cluster_security.mode=strict | 业务安全校验使用严格一致性门槛；无多数派或不能确认新鲜状态时不能继续宽松放行。relaxed 的代价与修改路径须单独评估，不作为本包默认。 |
| upstream.apps | 受控 App/domain/path/backend；Target 只是客户端请求事实。首次导入属于 bootstrap，运行中修改用下面的 runtime.apps。 |

　　监听地址、Raft ID/group/Join/peers、节点数据库/WAL/画像/Raft 路径、证书路径和 master/raft 环境变量名由 Operator 强制派生；其他业务参数保留用户输入或补缺省。不要同时手填相反的分布式部署事实。初始三个成员沿用基础数据路径；新增成员使用 data/members/<ID>/，使同一 PVC 上退役身份与新身份隔开。

### 3.3 runtime.apps：运行中的逻辑策略

```bash
kubectl -n threshold-system patch thresholdcluster threshold --type=merge \
  --patch-file=manifests/08-runtime-app.example.yaml
```

　　该文件是 patch 片段，不能单独 apply。apps 是本轮明确托管的 App 列表，每个 present 要写完整的 domains、paths、backends、subnet、lbPolicy；内部 Pool 既有配置保留。id 选择对象，state=absent 明确删除；从列表里省略某个 id 不等于删除该 App。使用 Merge Patch 时列表整体替换，已有其他托管项应一并保留。

　　链路是 CR → informer → runtimepolicy → 已验证 Leader → App 版本 CAS → Raft apply → 节点 Runtime。不是重启 Pod，也不是仅写 ConfigMap。成员正在扩缩容时优先完成成员步骤，App 声明会等待。直接 adminctl 与 CR 同时修改同一托管 App 会竞争，应选一个管理入口。逻辑变更必须检查实际业务拒绝/放行，不能只看 Kubernetes resourceVersion。

　　DNS backend 与 IP Target 是两个不同请求事实。若客户端上报后端 ClusterIP，应读取真实 Service IP，并显式加入同一个 App 的 backends；不要沿用旧测试集群的 10.105.117.247，不用宽 CIDR 代替受控后端。客户端能传输任意 TCP 协议，不代表系统已具有 Redis/MySQL 操作级 L7 插件解析器。

## 4. 扩缩容与维护

```bash
# 前提：已启用 07，预备 ordinal 3/4 证书，Token 有效，现有成员健康。
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":5}}'
kubectl -n threshold-system get pods,pvc -w
# 扩容/健康验收后才缩回三；不要一边等待一边连续修改目标。
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":3}}'
```

　　第四个 Pod 为 learner 时 Ready 只是一个门槛，还需要 Match 追上 Commit 并由 Server 再核验晋升；第五个不能提前作为 voter 创建。缩容保留 PVC，旧 ID 被退役，下次可能变为 `[1,2,3,6,7]`，Pod 序号不等于 Raft ID。只能从实际 status/member view 读取身份，不手工把 ID 改回 4/5。

　　7/9 需用原 CA 增补 ordinal 5..8 的独立叶子，该范围未完成真实集群验收。材料增补方式如下，不重签根、不替换现有随机密钥：

```bash
# 示例：补齐到七个 ordinal 的材料；此时还没有提交 replicas=7。
bash scripts/generate-demo-materials.sh .private/demo 7 extend
bash scripts/append-demo-certificates.sh .private/demo 7
# 独立核对资源/健康与证书后，才提交目标；不是跳过五直接把 STS 改为七。
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":7}}'
```

　　append 脚本验证现有两份 CA 与本地相同、旧键值完全相同，再使用 resourceVersion JSON Patch 增补缺键；不覆盖旧叶子，不替换 CA，不输出私钥。如果材料不是这套脚本生成或原私钥已丢失，不强行补造，应由原签发体系按同一信任链签发。九节点将目标改为 9；超过 9 不在当前 CRD 范围内。已退役身份只影响新 Raft ID，不影响按 Pod ordinal 准备证书文件名。

　　镜像升级先改 CR.spec.image，等模板更新，再逐 Pod 升级并验收；删除一个 Pod 是人工升级/故障注入动作，不属于 Operator 运行权限。每步恢复多数派/Ready 后才继续，不删 PVC。删除 CR 可能触发子资源垃圾回收，与缩容不是同一操作；不要拿 delete CR 当作停止/重建按钮。

## 5. 验收与排障

| 现象 | 检查与停止条件 |
| --- | --- |
| ImagePullBackOff | 看事件区分 EOF/超时、401、manifest 不存在、架构不符；在节点正确运行时核验镜像。不要把 API 可达当作 registry 可达。 |
| cache sync failed / Forbidden | 核对当前 Role、命名空间和 list/watch，读取具体错误；不能仅因日志建议检查权限就认定权限失败。 |
| Pending / PVC 未 Bound | StorageClass、provisioner、资源预算及 UID/GID 权限。不能删除旧 PVC 或 chmod 777 跳过。 |
| 挂载或 TLS 失败 | Secret 键名、leaf/key 对、CA/SAN/EKU/时间；不能用 insecure 跳过 peer 身份。 |
| Ready 数不足 | 进程健康、peer DNS、7001、多数派、日志应用进度。健康活性与业务就绪分开，不因缺多数派把所有节点重启。 |
| Operator 扩容停住 | 管理员 Token、status patch/Secret get/Pod get 权限、新节点证书、未知成员、保留卷 CR UID 和 follower Match。保留现场，不手改 STS 副本。 |
| 管理写 not leader | 重新查询 Leader；status 仅用于发现，不是已证明多数派。 |
| Pod Ready 但业务拒绝 | 是否登记 UUID/OS/IP，设备 auth_mode，客户端主密钥/时间桶，Target 是否精确受控，是否存在画像或其他策略拦截。不能回退直连。 |
| NodePort 在 VM 外不通 | API relay 和业务 relay 是不同端口；检查真实节点 IP、上游 NodePort 与 VM 映射。仅 TCP 成功不等于 TLS/业务成功。 |

　　最低业务验收要用项目客户端：未登记拒绝 → Leader 注册 UUID 并设置 dynamic_key → 每节点两条数据面得到真实后端响应 → 错误密钥/未授权目标拒绝 → 撤销后所有节点拒绝。HTTP 可再验证 runtime.apps 改变后的真实访问行为。adminctl register/set-auth 的参数与客户端 UUID/OS/IP 要一致；主密钥只分发给受信客户端，不能公开打印。

　　包内 reports/SCALING_ACCEPTANCE_20261009.md 是已有集群的实测证据，不证明每个新环境自动通过。新增交付模板做解析、配置生成、证书与脚本检查，不在现有测试集群再次执行首次初始化。后续跨宿主机网络分区、并发压测、备份恢复、资源 sizing、外部 NodePort/Hook 验收仍需按目标环境补做。
