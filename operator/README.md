# Threshold Operator：CRD、控制器与最小资源协调

[项目中文入口](../README.md) · [English overview](../README.en.md) · [当前源码部署：中文](../doc/USAGE.zh-CN.md) / [English](../doc/USAGE.en.md)

**版本说明（2026-11-26）：**下文的分阶段开发描述和 2026-10-09 镜像验收是历史记录。当前 main 已新增子资源 Informer 缓存、事件触发协调和成员 `confVersion` CAS；不能把旧镜像当成当前源码，也不能将本机新代码测试写成新版 K8S 验收。新装当前源码请先阅读上面的使用指南；历史交付脚本固定旧镜像，不自动生成最新兼容发行版。

　　云原生交付入口：[delivery/README.md](delivery/README.md)、[管理员手册](delivery/CLOUD_NATIVE_ADMIN_GUIDE.md)、[部署与配置指南](delivery/CONFIG_GUIDE.md)。维护者使用 delivery/build.ps1 生成白名单 ZIP，不包含现有凭据，不依赖 Helm。

　　最新真实验收：Operator `20261009-control-v4` 与 Server `20261009-control-v2` 已部署，成员协调开启；真实 3→5→3→5→3、五节点业务/动态 App、Leader 重启、保留 PVC 身份重分配与扩容中 Operator 重启通过。最终恢复三个 voter，保留五份 PVC。以 [SCALING_ACCEPTANCE_20261009.md](SCALING_ACCEPTANCE_20261009.md) 为最新能力证据；[RELEASE_20261009.md](RELEASE_20261009.md) 保留上一阶段 v3 发布记录。

　　本目录是独立 Go 模块 `Threshold/operator`，复用主模块的 gRPC pb；网关主模块不引入 Kubernetes 依赖。默认只观察，显式 `-apply` 写资源，`-runtime-credentials` 协调 App，`-membership` 启用逐成员/逐 Pod 扩缩容。三/五节点的真实业务闭环已验证，但单物理节点 minikube 不能证明跨宿主机容错。没有自动升级、Operator leader election 或 Helm 一键部署能力。成员协调与 Review 见 [SCALING_REVIEW.md](SCALING_REVIEW.md)，App 见 [DYNAMIC_CONFIG_REVIEW.md](DYNAMIC_CONFIG_REVIEW.md)。下文分阶段记录为历史学习过程。

　　代码注释约定：后续新增/修改的主干逻辑使用中文注释。策略选择需说明目的、选择理由、失败/更新行为和未实现边界，不只重复字段名字。StatefulSet 的逐项说明集中在 `internal/resources/build.go`，便于直接对照代码 review。

## 只定义用户可以声明什么

　　CRD 相当于新增一种 Kubernetes 资源的字段规范；CR 是用户提交的具体声明；控制器才负责把声明落实成 StatefulSet、Service 等对象。没有可写控制器时，单独安装 CRD 或提交 CR 不会启动 Threshold。早期步骤仅本地验证，后续真实部署和验收证据见 TEST_REPORT_20261009.md。

　　Review 先看 `config/samples/thresholdcluster.yaml`，理解使用者要填写哪些信息；再看 `config/crd/threshold.io_thresholdclusters.yaml`，对照字段约束；最后看 `internal/contract/schema_test.go` 的契约测试。

| 字段 | 初版边界 |
| --- | --- |
| image | Server 镜像引用，推荐已测试 digest；非空不代表镜像一定存在 |
| replicas | 默认 3，目标支持 3/5/7/9；须启用成员协调者，逐 Pod 推进，不开放 scale 子资源 |
| configMapName | 引用同命名空间公共输入模板，含 server.yaml 和 router_rules.yaml；节点文件由 Operator 生成 |
| tlsSecretName | 引用业务 TLS、peer mTLS 证书；不在 CR 中放私钥，不自动签发证书 |
| credentialsSecretName | 引用含 THRESHOLD_MASTER_SECRET、THRESHOLD_RAFT_SECRET 的 Secret；不在 CR 中放密钥值 |
| storage.size | 每个节点的数据卷容量，不共享 BoltDB/WAL；仅接受正整数 Mi/Gi/Ti |
| runtime.apps | 可选；明确托管的 App 路由字段，通过已启用的 gRPC 策略协调器动态提交；删除要显式 absent |
| storage.storageClassName | 缺省使用默认 StorageClass，显式空字符串表示不指定存储类；不承诺动态扩容 |

　　App、指纹和 Token 等运行中安全姿态仍由 Threshold 控制面管理；CR 初版不重复声明这些内容，避免两个控制面覆盖彼此。配置、Secret、StorageClass 是否存在，证书和 YAML 是否正确，不是该 schema 能验证的，需要后续控制器及真实部署检查。现阶段也不支持 namespace 搬迁、集群重建、节点身份复用或自动升级。

　　本地契约测试检查 YAML 可解析、结构节点类型、引用名称/容量模式、固定三成员、示例一致性。它不是 API Server admission 集成测试，不能据此声称 CRD 已成功注册。后续节点恢复 Ready 后，再单独确认安装权限并做服务端校验。

## 学习步骤 2：观察型控制器骨架

　　先顺着 `cmd/operator/main.go` 看启动：显式选择 kubeconfig 或集群内身份、显式 namespace、保留 TLS 校验和名称校验、创建 dynamic client、注册 SIGINT/SIGTERM、调用 Controller.Run。ServiceAccount 启动入口见步骤 5，尚未实际安装 Operator Pod；不默认读取其他 kubeconfig，不自动安装 CRD。

　　随后读 `internal/controller/controller.go`：

1. `New`：声明监听 threshold.io/v1alpha1 的 thresholdclusters，只看指定命名空间，注册新增/修改/删除回调。
2. `enqueue`：回调只保留 namespace/name；处理删除 tombstone，不保存事件对象，不做部署工作。
3. `Run`：先启动 informer，它完成初始 LIST 并持续 WATCH；初始缓存同步成功后才消费队列。启动同步预算 30 秒；缺少 CRD 或权限会失败，不伪装成启动成功。
4. `processNext`：从队列取一个 key，每次都调用 Done。失败以 100 毫秒到 30 秒的指数退避重试，成功 Forget 清除重试历史；当前一个 worker。
5. `reconcile`：用 key 从 informer 本地缓存读取 CR。观察模式只记录身份和版本，无 API GET；写入模式接资源生成与协调，写前有针对性地检查最新父/子身份。缓存中 NotFound 正常结束，删除中对象只记录。单次处理预算为 10 秒。

　　缓存反映 informer 目前已观察到的状态，不是线性一致的 API Server 读取。启动先完成缓存同步；后续由 LIST/WATCH 更新。队列合并通知后读取缓存当前对象，而不是事件里的旧对象。读取结果先 DeepCopy，避免后续生成资源时修改共享缓存。未来关键写入仍需处理 resourceVersion 冲突，不能依靠缓存保证最新授权或共识。

　　informer 是事件来源，工作队列是待处理名称集合，reconcile 才是后续比较期望/实际状态的位置。多次事件可以合并，不要求每个事件执行一次部署；同一个 key 正在处理时再收到事件，队列会记住并安排后续一次处理。初始 LIST 会把 Operator 启动前已经存在的 CR 也加入队列。

　　取消 context 会停止监听并唤醒阻塞的队列消费者，等待 informer 退出。控制器实例只运行一次。当前没有 leader election，可写模式同一命名空间只运行一个实例；部署多副本 Operator 前必须加入领导者协调。没有 status、finalizer、子资源监听或 Gateway 控制面调用；写入成功后每 30 秒复查子资源漂移。

本地跑通骨架，不需要启动 minikube：

```powershell
cd operator
go test ./internal/controller -run TestObserveLifecycle -v
go test -race ./... -count=3 -timeout 120s
go vet ./...
```

　　第一条使用 client-go fake API 的 LIST/WATCH，驱动真实 informer 和队列，依次验证启动前已有对象、新增、修改、删除和退出，并断言 reconcile 没有发起 API GET。其他测试覆盖事件去重、处理中新增事件、删除 tombstone、跨命名空间隔离、读取缓存当前状态、缓存读取故障的退避与成功清除计数、DeepCopy 隔离、启动取消、无资源写入和配置不进入日志。缓存故障为注入用例，不表示普通缓存读取会产生网络故障。这是本地组件集成，不是实际 API Server/网络/RBAC 集成测试。

真实环境在 CRD、命名空间已准备并授予该身份 **仅 thresholdclusters 的 get/list/watch** 权限后，才可手动运行：

```powershell
go run ./cmd/operator -kubeconfig ../.local/k8s/minikube-vm/kubeconfig.yaml -namespace threshold-system
```

　　这条命令不安装 CRD、不创建命名空间或 CR、不读取 Secret、不生成 Pod。当前尚未在真实 minikube 中运行这条骨架；不要把既有 clustercheck 的 HTTP 200 当成 CRD 已安装或 watch 权限已验证。

　　实现采用 client-go 的 informer/工作队列模式；可对照 [Kubernetes 官方 sample-controller](https://github.com/kubernetes/sample-controller/blob/master/controller.go)，不需要现在理解其全部代码。

## 学习步骤 3：最小 reconcile 的业务逻辑

　　这一步不把整个部署过程塞进事件回调。阅读顺序是 `controller.reconcile` → `resources.Build` → `Writer.Ensure` → `checkImmutable`。Build 是纯函数，Ensure 才是副作用边界；观察模式不调用两者。

　　Build 将一个 CR 转为三个对象：`<name>-peer` Headless Service、`<name>-client` NodePort Service、`<name>` StatefulSet。生成对象带有 CR UID 的 controller ownerReference，标签包含集群名称，避免同命名空间的不同集群混选。名称暂要求 DNS label 且不超过 50 字符；该额外限制由生成器检查，当前 CRD 本身尚未前置限制 metadata.name。三个 voter 并行创建，peer Service 在 Pod 未就绪时也发布地址，避免就绪依赖多数派但节点彼此无法发现。

　　StatefulSet 使用 OnDelete：镜像修改只改变模板，不自动重启已有 Pod；Operator 也不删除 Pod。readiness 使用 7002 的 `/health/ready`，startup/liveness 使用 `/health/live`。NodePort Service 仅发布 50051/8443，NodePort 由 API Server 分配；Raft 7001 和健康 7002 不发布到该业务 Service。当前没有反亲和/PDB/NetworkPolicy/容器资源配额配置，不宣称跨节点生产可用。

　　每个 Pod 一个名为 data 的 volumeClaimTemplate，持久化路径 `/var/lib/threshold/data`。PVC 在缩容/删除 StatefulSet 时保留，模板标签保存 CR UID。日志使用 emptyDir 并输出 stdout，Pod 更换后本地日志不保留，长期审计须另接日志采集。运行身份/组和 fsGroup 为 10001，根文件系统只读、无额外 capabilities、不挂载 Kubernetes 身份 Token。

启动挂载约定（引用资源必须预先准备；本 Operator 不读取或生成 Secret 内容）：

| 引用 | 所需键/行为 |
| --- | --- |
| 输入 ConfigMap | `server.yaml`、`router_rules.yaml`；保留用户所有权，不挂载到 Pod |
| 生成 ConfigMap | `<name>-config`，包含 `<name>-0.yaml`、`<name>-1.yaml`、`<name>-2.yaml`、`router_rules.yaml`；只读挂载 `/etc/threshold` |
| 节点 YAML | node_id 分别 `<name>-0/1/2`，Raft ID 分别 1/2/3，三个节点 group_id 和 peers 相同；peer 名称 `<name>-N.<name>-peer:7001`；health 监听 `0.0.0.0:7002`，业务监听 50051/8443 |
| TLS Secret | 每节点 `<name>-N.server.crt`、`.server.key`、`.peer.crt`、`.peer.key`；共享 `peer-ca.crt`、`ca.crt` |
| 证书挂载 | Secret 按 Pod 名映射成目录，subPathExpr 只读挂载到 `data/certs`；独立 CA 挂载到 `data/ca`，文件权限 0440 |
| Credentials Secret | `THRESHOLD_MASTER_SECRET`、`THRESHOLD_RAFT_SECRET`，以 secretKeyRef 注入同名环境变量 |

　　Downward API 提供 POD_NAME，启动参数选 `/etc/threshold/$(POD_NAME).yaml`，不需要 shell/initContainer。步骤 4 负责生成节点 YAML。peer 证书 SAN 需匹配配置中的 DNS 名称。生成器不校验证书或真实 Backend 连通性；Secret 缺键会由 Kubernetes 挂载阻止启动，完整配置语义仍由 Server 启动检查发现。

　　配置和密钥引用的更新不等于热生效：Server 在启动时读取 YAML，环境变量和 subPath 证书也需要重建 Pod 才更新。当前不做自动轮换，不使用 ConfigMap 自动改写运行中 App/指纹策略；这些由网关控制面管理。已提交的 Raft 安全配置仍由网关自身恢复。

　　Ensure 先确认 live CR UID/generation 与缓存一致且未删除，拒绝使用已过期的父身份；再检查旧 PVC 的 UID 标签，拒绝同名新 CR 隐式复用旧 Raft 卷。检查三个子资源的 controller ownerReference 后才开始写：不存在则 Create，存在则 Server-Side Apply。更新携带观测到的子资源 UID/resourceVersion，并不启用 force；资源归属错误、并发冲突和不支持的存储/身份变化会返回错误，经原队列退避重试。绝不通过删除重建来绕过冲突。

　　使用 [Server-Side Apply](https://kubernetes.io/docs/reference/using-api/server-side-apply/) 让 API Server 管理声明字段，避免把已分配 ClusterIP/NodePort 写成空值。重复 Ensure 仍可能发送 apply 请求；幂等是指期望状态不重复创建、结果收敛，不是完全没有 API 请求。SSA 的实际字段所有权与默认化仍需真实 API Server 验证。OnDelete 和 PVC 保留语义见 [StatefulSet 文档](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/)。

　　三对象写入不是事务：例如 peer Service 创建成功、业务 Service 失败，下次从已有资源继续收敛，不回滚或删除已创建对象。预检查能阻止已知的归属/身份问题，但不能消除所有并发窗口。日志 `resources ensured` 只表示资源 API 操作完成，不代表 Pod 已 Ready 或 Raft 已形成共识。

写入模式需要 CR get/list/watch、ConfigMap/Service/StatefulSet get/create/patch、PVC get 权限；当前无需 Secret get、Pod delete 或 PVC delete。CRD、namespace、公共输入 ConfigMap、Secret 必须先准备；生成 ConfigMap 由 Operator 创建。仅在单实例和权限已确认后，才能手动使用：

```powershell
go run ./cmd/operator -kubeconfig ../.local/k8s/minikube-vm/kubeconfig.yaml -namespace threshold-system -apply
```

　　本次没有执行这条命令，也没有修改真实 minikube。

### 本地验证边界

　　资源测试覆盖生成的 selector/ownerReference、三成员并行启动、OnDelete、独立 PVC 保留、只读挂载、Secret 引用、健康端口、非法配置、首次创建/重复 apply/镜像修改、异主资源拒绝、旧 CR/旧 PVC 身份拒绝、存储变化与 Pod 数漂移拒绝、部分创建失败恢复、冲突返回。另用本地 HTTP 服务核对真实动态客户端的 ApplyPatchType、fieldManager、不强制抢占、UID/resourceVersion 和不声明分配端口。fake 客户端本身不执行 SSA 的完整字段所有权算法。

　　控制器组件测试还覆盖真实 informer→队列→缓存→Build→fake API 创建两个 Service 和一个 StatefulSet。它没有真正创建 Pod/卷或运行 Server；尚需集群 admission、RBAC、Secret 挂载、PV 权限、DNS、三节点 Raft 和两种业务入口的实测。集群级升级、扩缩容、数据恢复和可写 Operator 多副本均未完成。

　　2026-10-08 本轮 `go test -race ./... -count=3 -timeout 120s`、`go vet ./...`、`go run ./cmd/operator -h` 均通过。race 三轮包结果：contract 1.838 秒、controller 8.066 秒、kubeaccess 2.601 秒、resources 2.449 秒；这些是测试耗时，不是性能基准。真实集群安装/启动仍未执行。

　　能修改 CR 的身份实际上可以影响工作负载镜像和 Secret 引用，属于敏感部署权限；当前应仅交给可信管理员，不能给普通设备用户。命名空间和 RBAC 隔离要在真实安装阶段一并验证。

## 学习步骤 4：公共模板变成 Pod 启动配置

　　Review 顺序：`Writer.Prepare` → `BuildWithBootstrap` → `configureNode` → `Writer.Ensure`。Prepare 读取 CR 引用的同命名空间 ConfigMap；BuildWithBootstrap 是纯函数，将公共模板派生为三份配置，再连同两个 Service、一个 StatefulSet 返回四个期望对象。输入对象和缓存 CR 不被修改，生成结果由 CR UID 所有权保护，先提交配置、再提交工作负载；四对象操作不是事务。

　　示例见 `config/samples/bootstrap-configmap.yaml`。输入必须含单文档映射 YAML 的 server.yaml 和 router_rules.yaml，总长度不超过 256 KiB；重复键、多文档、错误结构、缺文件、输入引用自己的生成 ConfigMap 均拒绝。它只检查 YAML 结构，不替代完整 Server、Router 或外部 Runtime 的语义校验。模板不应包含私钥、认证密钥；Operator 不读取 Secret，Pod 通过 Secret 引用获取凭据。

　　部署布局由 Operator 接管：业务监听 50051/8443，Raft/健康监听 7001/7002；节点名称和 ID 对应 ordinal，三个 peer 地址对应 Headless Service；group_id 使用 CR UID，同名重建不会沿用旧集群身份。数据路径指向独立 PVC，证书路径与只读挂载匹配，认证密钥仅绑定环境变量名。初版三个节点均 join=false，属于全新三成员 bootstrap，不支持扩缩容或旧卷隐式接管。

　　App、跨应用策略、插件定义、指纹匹配策略、认证窗口、资源预算及其他未接管字段按 YAML 语义保留；重新编码不保留原注释和排版。动态密钥 enabled 缺省补为 true，显式 false 保留 mTLS 选择。初版要求 direct_connect、router、security_runtime 开启，显式关闭则拒绝，不擅自打开。缺省值仍由 Server 解析器补齐；不表示任意外部文件路径已具备挂载，插件引用的额外文件目前需要另行设计。

　　模板每次 reconcile 从 API 读取，周期复查可观察输入更新；生成 ConfigMap 更新不等于运行中配置热生效。已有 Server 仍用启动时配置，Secret 环境变量和证书 subPath 也不会自动更新，OnDelete 不主动重启 Pod。安全姿态动态修改仍走原控制面；后续再设计重启/升级编排，避免同时停掉多数派。

　　本地测试增加三节点身份/DNS/挂载、业务配置保留、输入隔离、歧义 YAML 拒绝、生成配置首次创建/重复 apply/模板变化及 immutable 冲突。控制器测试已接通 informer→队列→缓存→Prepare→四资源写入。可显式设置 `THRESHOLD_OPERATOR_CONFIG_E2E=1` 运行 `TestBootstrapActualServerParser`，将本次生成的三份 YAML 交给主项目真实配置解析器。这仍不是三个真实 Pod 启动测试，尚未验证集群 DNS、挂载权限或业务连通性。

　　2026-10-08 步骤 4 验证通过：Operator `go test -race ./... -count=3 -timeout 120s`、`go vet ./...`；真实 Server 解析器分别接受示例和自定义模板生成的三份配置；根模块 `go test ./pkg/config ./scripts -count=1 -timeout 120s`。未连接或修改真实 minikube，未声称完成 Pod 部署或集群业务验证。

## 学习步骤 5：Operator 在集群内用什么身份运行

　　这一轮只补身份入口和最小权限清单，不增加工作负载部署、Helm、自动扩缩容或重启能力。Review 从 `cmd/operator/main.go` 的身份选择开始，再看 `internal/kubeaccess/operator.go:LoadOperator`，最后对照 `config/rbac/operator.yaml`。

　　本地开发使用 `-kubeconfig <path>`；未来运行在 Pod 内时使用 `-in-cluster`，两者互斥，仍必须明确指定 `-namespace`。两种方式都默认只观察，`-apply` 才启用资源写入。没有凭据、凭据加载失败或同时指定两种身份时直接失败，不偷偷读取宿主机的全局 kubeconfig，不把本地管理员配置复制进 Operator 镜像。

　　集群内身份使用 client-go 的 `rest.InClusterConfig`：从 Kubernetes 注入的服务地址和挂载的 ServiceAccount Token/CA 建立配置。该 Token 是 Operator 调用 Kubernetes API 的身份，不是设备动态认证密钥或 Raft peer 密钥。保留 BearerTokenFile 让 transport 支持文件中的 Token 刷新，不将其固化为仅有内存 Token 的配置；刷新由 client-go 实现，不承诺文件变化立即被下一次请求采用。

　　仍要求 HTTPS、集群 CA 和 TLS 校验，缺少 CA 时显式失败，不接受混合证书身份、身份冒充或外部认证程序。主入口仍绕过环境代理、拒绝重定向，不打印 Token 内容。原 clustercheck 的客户端证书认证契约没有放宽，也不自动变成集群内探针。

　　权限使用同命名空间的 Role/RoleBinding，不使用 ClusterRole：CR get/list/watch；ConfigMap、Service 和 StatefulSet get/create/patch；PVC 仅 get。公共模板由管理员预先准备，派生资源由 Operator 协调；PVC 创建由 StatefulSet 控制器完成。本轮不授予 Secret get、Pod delete、PVC delete、CRD 安装权限，也没有 status/leader election 的权限。安装者需要另有 namespace、CRD、RBAC 的创建权限。服务账户本身启用身份挂载，业务 Server Pod 则保持禁止挂载 Kubernetes Token。

　　“没有 Secret get”不意味着能创建工作负载的身份不敏感：它仍能通过 Pod 模板引用同命名空间 Secret。能修改 CR 的用户也能影响镜像和凭据引用，因此这套权限只面向可信管理员，不能当作多租户隔离机制。本版同命名空间仍只运行一个可写 Operator。

未来可写 Operator Pod 中的命令约定（首次安装包只观察、不加 -apply，见步骤 7）：

```text
operator -in-cluster -namespace threshold-system -apply
```

　　Pod 需要指定 `serviceAccountName: threshold-operator`，不能沿用 Server Pod 的 `automountServiceAccountToken: false`。`config/rbac/operator.yaml` 只创建身份和授权，不会启动 Operator 或 Threshold。命名空间目前固定为示例的 threshold-system；以后 Helm 参数化时应同步修改 ServiceAccount、Role、RoleBinding 和启动 namespace。

　　本地测试验证互斥选择、不自动回退、加载错误不暴露凭据、缺 CA/Token 文件/TLS 校验拒绝、原配置复制隔离。真实 HTTPS 回环测试确认 transport 使用 Token 文件认证、保留 HTTP 403 并拒绝错误服务端名称；契约测试核对权限集合和绑定目标。没有验证真实 ServiceAccount 签发、长期轮换、RBAC admission 或集群内启动，仍需后续真实部署测试。

　　2026-10-08 步骤 5 的 Operator 全量竞态测试三轮及 `go vet ./...` 通过；CLI 帮助可看到 `-in-cluster` 与互斥 kubeconfig 的约定。未访问或修改真实 Kubernetes 集群。

## 学习步骤 6：把 main 打包成 Operator 镜像

　　`Dockerfile` 现在使用仓库根目录作为上下文，通过专用白名单 `operator/Dockerfile.dockerignore` 仅复制模块和共享 gRPC 协议源码，编译 `cmd/operator`。运行层仅包含静态程序和系统 CA；入口为 `/usr/local/bin/threshold-operator`。不包含 Server、管理员 kubeconfig、CR 配置或私钥，不包含 shell/编译器。运行身份为 UID/GID 10001，支持只读根文件系统。启用动态策略后还会访问网关 gRPC，但不需要 EXPOSE 业务端口，也没有新增健康服务。

在项目根目录的 WSL/Linux Docker 环境构建和检查入口：

```bash
docker build --network=host -f operator/Dockerfile -t chengzhangpei/threshold-operator:dev-runtime .
docker run --rm --network none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges \
  chengzhangpei/threshold-operator:dev-20261008 -h
```

　　`-h` 只证明镜像中的入口程序能运行，不证明访问 API 或部署集群成功。在没有 ServiceAccount 挂载的普通容器里使用 `-in-cluster` 应失败；这属于预期保护，不应使用跳过 TLS 校验或放入管理员凭据来规避。后续 Deployment 才负责指定 SA、namespace 和显式 `-apply`，本轮不安装资源。

　　镜像存在于本机 WSL Docker 不意味着虚拟机 minikube 能拉取；实际部署前需推送可访问仓库或导入 minikube。本轮已推送 DockerHub，尚未制作 Helm Chart 或安装 Deployment；集群侧实际拉取仍需验证。

　　2026-10-08 实际构建：常规源码 Dockerfile 在 proxy.golang.org 下载依赖时超时。本轮使用本机 Go 1.25.10 已缓存并校验的依赖，交叉编译 CGO_ENABLED=0、linux/amd64 的 cmd/operator，再用 Dockerfile.prebuilt 打包。备用上下文为根目录 .cache/operator-build，仅含本次程序产物和公共系统 CA；将 Dockerfile.prebuilt.dockerignore 同时复制为该上下文的 .dockerignore。源码 Dockerfile 保留，网络恢复后仍可直接源码构建，不关闭校验或绕过 TLS。

　　本地镜像标签为 `chengzhangpei/threshold-operator:dev-20261008`。实际容器在非 root、只读根文件系统、cap-drop=ALL、no-new-privileges、network none 条件下运行 `-h` 成功；没有 SA 的普通容器以 `-in-cluster -namespace threshold-system -apply` 启动时退出码为 1，错误明确且无凭据泄漏。本轮 Operator `go test ./... -timeout 120s` 再次通过。这些仅证明打包和入口行为，不证明 informer 已连接集群、RBAC 已授权或三个 Threshold Pod 已启动。

　　2026-10-08 DockerHub 推送完成，并通过远端 imagetools inspect 核对 digest。部署固定引用：`chengzhangpei/threshold-operator@sha256:718475276af498fd5477ec907994d758102be741abc8357895ec739861559fbb`，运行平台 linux/amd64。OCI index 中另有 attestation manifest，不代表额外支持一种 CPU 架构。推送未操作真实集群，也没有验证仓库对集群匿名拉取的权限。

　　Helm 是安装/升级资源声明的入口，不是 Raft 成员控制器。未来 values 可渲染 Operator Deployment、权限清单和 ThresholdCluster；修改 CR 后由 reconcile 落实。也可以直接通过 Kubernetes API 或 kubectl 修改 CR，不强制使用 Helm。若对象由 Helm 管理，应同步维护 values，避免后续 helm upgrade 把手工修改覆盖。

　　需要区分 Operator 自身副本数和 ThresholdCluster.spec.replicas：当前 Operator 没有 leader election，可写实例保持一个；Threshold 固定三个 voter，CRD 拒绝其他数量。未来扩缩容需要 Operator 编排 Pod、Raft ConfChange、追日志与成员晋升/移除，不能仅放开 schema 或在 Helm 中改 StatefulSet replicas。业务 App、指纹、Token 等安全姿态仍由 Threshold 的 gRPC 控制面管理，不因接入 Helm 就迁移到 CR。

## 学习步骤 7：只观察的首次安装包

　　`config/install/deployment-observe.yaml` 声明单实例 Deployment，使用已发布 digest、ServiceAccount 身份和显式 namespace；不带 -apply，不提交 ThresholdCluster。策略为 Recreate，非 root、只读根文件系统、禁提权、drop ALL，初始 demo 资源预算为 requests 100m/64Mi、limits 500m/256Mi。程序尚无健康 HTTP 接口，不伪造探针；Pod Ready 后还需确认 cache synced 日志。

　　首次验证 ZIP 为根目录 `.cache/operator-observe-20261008.zip`，只含 Namespace、原 CRD、原 RBAC、观察模式 Deployment、README 和 SHA256SUMS.txt，没有源码或任何凭据。虚拟机无需拿到整个项目；解压后按 README 分阶段安装，集群不健康或发现已有同名冲突资源时先停止。哈希清单只用于传输校验，不是签名。本轮本地契约测试三轮通过，并逐文件验证 ZIP 内容与源文件完全一致；尚未执行真实集群安装、RBAC admission 或镜像拉取。

## 学习步骤 8：三节点输入声明，仍保持观察模式

　　`config/demo/` 提供 CR 和公共 ConfigMap，副本固定三、strict 安全模式、动态密钥认证开启；后端约定为同命名空间 threshold-demo-backend 的完整 Service DNS:8080，不放行宽网段。本轮画像关闭、不配置外部插件，仅用于后续逐层部署验证。真实后端、证书/密钥 Secret、管理员/设备注册及业务测试都尚未完成。

　　输入包为根目录 `.cache/operator-demo-inputs-20261008.zip`，只含两份声明、README 和哈希清单。虚拟机可在确认既有 Operator 未带 -apply、无同名冲突资源后，按 README 做 server-side dry-run 并提交两份声明，验证 observed cluster/action=none，然后停止。本轮不启用资源写入；引用的 Secret 尚不存在也可被 CRD 接受，不表示后续工作负载可启动。

　　2026-10-08 本地 demo 契约测试通过，生成的三个节点 YAML 通过主项目实际 Server 配置解析器；输入 ZIP 逐文件字节校验通过。仅新增声明和测试，不改变 Operator 实现，不需要重新制作镜像。实际集群 CR admission/informer 观察须由虚拟机环境单独验证。

## 连接检查

从项目根目录执行：

```powershell
cd operator
go run ./cmd/clustercheck -kubeconfig ../.local/k8s/minikube-vm/kubeconfig.yaml
```

　　工具显式加载指定 kubeconfig，使用集群 CA 和客户端证书/私钥，并保留 `tls-server-name`。目前通过虚拟机 IP 的 TCP 转发访问 minikube，证书名称仍是 minikube；访问 IP 与校验证书名称不同并不意味着要跳过 TLS 校验。工具禁止 HTTP、insecure TLS、外部凭据执行程序、身份冒充和重定向，不使用全局 kubeconfig，也不打印证书、私钥、Token 或原始 kubeconfig。

　　读取路径为 `/version`、`/readyz`、节点、kube-system Pod 和 StorageClass。JSON 输出仅包含版本及必要的资源概要，每条检查都保留 HTTP 状态。HTTP 403 表示某项资源没有读取权限，不能被混同为网络不通；所有检查通过才返回退出码 0。单请求超时 10 秒、整组预算 30 秒，响应大小有界。全部操作是 GET，不申请资源、不安装 CRD、不修改 RBAC、不读取 Secret。

## 学习与 Review 顺序

1. `internal/kubeaccess/client.go:Load`：kubeconfig 描述集群地址、信任 CA、访问身份和 context；它不是集群本身的配置。
2. `New`：由 client-go 创建带客户端证书且校验服务端身份的 HTTP transport，不需要安装 kubectl。
3. `Probe`：Kubernetes API 本质上是认证授权后的 HTTPS 请求，确认网络、TLS、身份和每项读取权限。
4. `cmd/clustercheck/main.go`：命令行入口、全局超时及安全输出。

## 测试

```powershell
cd operator
go test -race ./...
go vet ./...
```

　　单测使用真实双向 TLS 测试服务，覆盖 CA/客户端证书/名称校验、真实 GET、资源 403、错误证书名称、取消、非法 TLS 配置、缺少私钥以及 kubeconfig 中的外部凭据执行程序拒绝。普通单测不访问你的集群。实际集群连接通过上述 clustercheck 命令单独执行。

　　根目录 `go test ./...` 不会遍历这个独立子模块，需要显式在本目录测试。真实环境的凭据保存在根目录已忽略的 `.local/k8s/`，不得复制到本模块、镜像或 Helm Chart 中。API 只读验证不等于已确认 Operator 安装所需的资源创建和集群级 CRD/RBAC 权限。

## 实际环境验证：2026-10-05

　　通过 `https://172.31.88.140:18443` 及 kubeconfig 的 `tls-server-name: minikube` 成功访问，未关闭证书校验。五条 API 检查均 HTTP 200：Kubernetes v1.34.0；minikube 节点 Ready、InternalIP 为 192.168.49.2；8 个 kube-system Pod 均 Running 且容器 Ready；默认 StorageClass 为 standard，provisioner 为 k8s.io/minikube-hostpath。没有执行集群写入，也未证明后续 CRD/RBAC 安装权限。

　　初次普通沙箱单测受到 Windows 出站回环套接字权限限制，失败原因是 connectex access permissions，不是通过修改 TLS 验证解决；在具有网络访问权限的环境中重新运行测试。访问凭据及真实 API 响应正文未写入版本库。

　　最终 `go test -race ./... -count=5 -timeout 120s` 五轮通过（kubeaccess 包 3.717 秒），`go vet ./...` 通过。TLS 专项同时覆盖不受信任的服务端 CA、不受信任的客户端身份及错误服务器名称拒绝。
