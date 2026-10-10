# Threshold 云原生管理员手册

　　交付版本：Operator 20261009-control-v4 / Server 20261009-control-v2，Linux/amd64。本文面向负责部署、策略管理与扩缩容的管理员；部署命令和字段逐项解释见 [配置与部署指南](CONFIG_GUIDE.md)。安装 CRD 和一个 Operator 后，通过 ThresholdCluster CR 声明集群的部署目标及明确托管的 App 策略。

　　当前是一个 Raft Group，不做分片。已经完成真实三/五 Pod 扩缩容和业务验收；单物理节点 minikube 的结果不能等同于跨宿主机高可用证明。包内 reports 保留测试过程和能力边界。操作新环境仍要独立验收，不能因为报告通过就省略本环境的存储、证书和业务验证。

## 1. 交付内容与阅读顺序

| 文件 | 管理员用途 |
| --- | --- |
| README.md | 包入口、版本与不包含的内容 |
| CONFIG_GUIDE.md | 从零部署命令、全部公开 CR 字段、启动 YAML 与 Secret 约定 |
| CLOUD_NATIVE_ADMIN_GUIDE.md | 架构、日常运维、扩缩容、调优、Operator 原理与故障处置 |
| manifests/00..07 | 命名空间、CRD、RBAC、公共配置、可选后端、分阶段 Operator 与 CR |
| manifests/08-runtime-app.example.yaml | App Merge Patch 示例，不是独立 Kubernetes 对象 |
| scripts/ | 新装测试证书/密钥、创建 Secret、同 CA 增补节点材料 |
| bin/adminctl | Linux/amd64 管理客户端；解压后执行 chmod +x |
| reports/ | 已完成的真实扩缩容报告和源码 review 路径 |
| SHA256SUMS.txt | 校验解压文件是否与交付一致 |

　　推荐顺序：先读本章和第二章确认架构；按 CONFIG_GUIDE 第 1、2 节完成首次安装；返回本手册第三至六章进行日常管理；需要理解实现时看第七章。所有命令默认在解压后的目录执行，命名空间为 threshold-system，CR 为 threshold。不要对 manifests 整个目录执行 apply：05 和 07 更新的是同一个 Deployment，必须分阶段执行；08 只能作为 patch 输入。

　　包不含 kubeconfig、管理员 Token、密码、CA 私钥、设备主密钥或现有环境证书，也不含镜像 tar。固定 digest 的镜像需要节点能拉取，或由管理员安全离线导入。证书脚本用于生成新的本地 demo，不是证书自动续期系统。不要把使用后包含 .private 或 admin/data 的解压目录重新压缩发送。

## 2. 云原生架构与责任划分

　　用户提交 CR；API Server 保存期望状态；Operator 的 informer 观察 CR，并将名称放入工作队列。协调循环读取当前声明，分别处理 Kubernetes 资源和网关控制面。前者管理 ConfigMap、Service、StatefulSet 与节点数量；后者使用管理员身份调用 Threshold 的 gRPC 控制面，执行 App 变更和 Raft 成员变更。Operator 是两个操作集合的协调者，不实现第二套 Raft，不直接修改网关数据库。

　　业务请求经 NodePort Service 到一个就绪的 Server Pod。每个 Server 有自身 Node、设备安全入口和 Runtime，持有自己的持久化副本；三个或五个 Pod 组成同一 Raft Group。受控目标由网关策略解析，真实后端并不在 Raft Group 中。Mode2 使用 SOCKS5 客户端及 gRPC 数据通道；Mode3 使用 TCP Listener、v3 握手和 Stream V1。两者复用后半段安全与发送组件，但建立连接的协议不同。

　　Headless peer Service 提供稳定 Pod DNS，并在 Pod 未就绪时发布地址，让节点能够先相互通信、形成多数派；client Service 只发布就绪的业务端点。Raft 7001 和健康 7002 不作为 NodePort 对外暴露。具体客户端入口由 kubectl get service 获取，不把某次测试分配的端口写成永久端口。VM 外的 TCP relay 是环境网络设施，不是 Operator 自动创建的能力。

| 状态类型 | 持有者与管理方式 |
| --- | --- |
| CR、StatefulSet、Service、公开 ConfigMap | Kubernetes 保存；Operator 根据 CR 协调，不能绕过父资源直接长期修改派生对象 |
| 设备登记、认证姿态、管理员及已支持的运行中安全配置 | Threshold 控制面提交确定性的命令，由既有共识路径应用；不是通过共享 PVC 保持一致 |
| 每成员 Raft 日志、设备树等本地持久化文件 | 各成员独立 PVC；不要同时挂载一份 BoltDB/WAL 给多个副本 |
| CA、叶子私钥、共享认证密钥、控制 Token | 外部签发/Secret 分发；不因加入 Raft 就自动同步、续期或轮换 |
| 活动 TCP 会话、连接池、缓冲、日志与画像历史 | 本地运行状态；不能把它们理解为 Raft 复制的活动会话或全局历史 |
| 外部 RuntimePlugin 微服务 | 外部运维；本包不自动部署 SAGE 或其他插件后端 |

　　通用 TCP 透明传输不等于任意协议都有操作级安全分析。Stream Chunk 不代表完整 HTTP 请求、Redis 命令或 MySQL SQL。连接级认证、指纹和受控路由适用于流式路径；HTTP Adapter 在能形成业务操作的显式路径上执行跨 App、字段过滤与插件决策。部署与汇报时应保留这条边界，不把 HTTP 安全能力泛化到所有上层协议。

## 3. 首次安装与基本验收

　　首次安装有两阶段，这是为了避免启动循环依赖。先准备独立 PVC 所需的存储、两类证书、两个用途不同的随机密钥和公共配置；安装 05，使 Operator 能创建初始三个 Server。形成集群后，在真实 Leader 初始化管理员并登录，创建 threshold-operator-control Secret；最后用 07 为同一个 Operator 启用 App 和成员协调。完整命令见 CONFIG_GUIDE 2.1–2.5，不要先挂一个不存在的 Token Secret 再等待业务启动。

　　安装者需要创建 CRD 的权限，Operator 运行身份仅有指定命名空间 Role。业务 Pod 不需要 Kubernetes API 身份。已有同名资源、旧 PVC 或管理员时，不照抄新装流程：先核对对象 UID、所有权、持久化身份和 CA，再决定是否属于同一集群。新建同名 CR 不是恢复旧 CR 身份。

```bash
sha256sum -c SHA256SUMS.txt
kubectl -n threshold-system get thresholdcluster threshold
kubectl -n threshold-system get pods,services,pvc
kubectl -n threshold-system logs deployment/threshold-operator --tail=60
```

　　验收分四层。第一层是资源生成和权限：informer 同步，派生资源存在，PVC 独立 Bound。第二层是进程和共识：Pod Ready、实际成员数与角色正确、Leader 存在、成员能推进。第三层是安全配置：独立测试设备注册与撤销的结果在全部成员可观察，App 配置改变真实放行/拒绝行为。第四层是业务：可信设备通过 Mode2/Mode3 得到真实后端响应，错误密钥和未授权目标被拒绝。仅端口可达、Pod Running 或 CR resourceVersion 增长都不能代替后两层。

　　附带 adminctl 是管理工具，不是完整的 SOCKS5/透明 Hook 业务客户端。本包用于部署和运维；协议客户端源码与完整 e2e 脚本仍在 Threshold 项目中。如果只交付此 ZIP，接入业务设备时还需按其平台交付对应客户端及受保护的设备认证材料，不能把 adminctl 当业务客户端使用。

## 4. 日常安全姿态管理

### 4.1 两种配置入口，不要混用同一对象

　　部署事实由 CR 管理：镜像、目标 voter 数、引用的配置和 Secret、存储规格。启动 YAML 描述启动参数；修改它不会自动热更新全部运行中进程。运行中的 App 路由可以通过 CR.spec.runtime.apps 托管；Operator 会调用统一 gRPC 变更入口，形成共识后应用到 Runtime。指纹、认证模式、跨 App Token 等目前仍通过 adminctl 操作，不存在相应的全量 CR 字段。

　　选择 CR 托管某个 App 后，不再同时用 adminctl 改它，否则后续协调可能重新施加 CR 的声明。runtime.apps 不是一个实时查询结果，它是一组明确托管的目标。省略某 App 不等于删除；删除必须显式 state: absent。Merge Patch 对数组整体替换，更新一个 App 时保留其他需要继续托管的项。完整示例和实际行为见 CONFIG_GUIDE 3.3。

```bash
kubectl -n threshold-system patch thresholdcluster threshold --type=merge \
  --patch-file=manifests/08-runtime-app.example.yaml
```

　　修改后检查 Operator 日志，并在真实业务路径验证允许的目标仍可访问、移除的目标被拒绝。该路径不通过 Pod 重启实现。成员变更未稳定时 App 协调会等待，不需要管理员反复 patch 或改 StatefulSet。

### 4.2 管理客户端规范

　　管理客户端从当前目录的 data/ca/ca.crt 读取可信 CA，登录后将 Token 保存到 data/admin.token。必须先准备正确 CA；缺失 CA 不能被当成可接受的明文管理方式。管理写请求使用真实 Leader；业务 Service 的随机转发不是可靠的管理写目标。首次安装使用本包的 localhost SAN 和 Pod 端口转发，具体方法见 CONFIG_GUIDE 2.4。

　　先通过对应子命令的 -h 查看参数，然后执行操作。可用操作族包括 init/login/logout，register/unregister/list，set-auth/show-auth/list-auth，app get/list/upsert/delete，cross-token，portrait，runtime-status，reload 和 cluster。不要把 cluster 的底层 learner/promote/remove 当作 CR 扩缩容的日常入口：开启成员协调后由 Operator 统一执行，避免两个协调者竞争。

　　设备注册前确认 UUID、OS、IP 等事实与实际客户端上报一致；NAT/relay 下不能凭宿主机 IP 猜测设备事实。dynamic_key 认证还需要受保护的客户端材料、匹配的时间桶参数及同步时钟。撤销必须验证每个业务节点实际拒绝。设备业务失败时不直接关闭指纹匹配或扩大路由范围来“先跑通”。

　　跨 App Token 对应既有跨应用策略，不是可以任意绕过路由的全局通行证。Token 输出仅进入受保护的本地操作环境，不粘贴到日志、CR 或报告。HTTP 的授权、过滤和外部插件配置需要独立业务验收；CR 当前只托管 App 路由字段，不承诺能声明所有 RuntimePlugin 拓扑。

　　画像是历史累计的异步检测，不是每次连接立刻执行一次同步分类。当前交付启动模板默认不启用画像；启用前独立评估误报、阈值与解除流程，不能把单节点画像历史说成集群已共识的历史。修改网络监听、密钥环境变量等启动事实也不属于当前在线 App 变更接口。

### 4.3 管理员 Token 续期

　　demo Token 默认为 24 小时，Operator 不自动登录和续期。到期前在可信操作端重新 login，更新控制 Secret 的 token；只读目录挂载由 Kubernetes 逐步刷新，随后确认协调恢复。不要把整个 Operator 改成 root 来解决权限，也不要在 CR 填管理员密码。

```bash
# 先在 admin 目录完成登录，再回到包根目录。管道输出不要保存到日志。
kubectl -n threshold-system create secret generic threshold-operator-control \
  --from-file=ca.crt=admin/data/ca/ca.crt --from-file=token=admin/data/admin.token \
  --dry-run=client -o yaml | kubectl apply -f -
```

## 5. 扩容、缩容与升级

### 5.1 扩缩容前检查

　　当前 CR 接受 3/5/7/9，初始必须三个，真实验收范围为三和五。七/九属于已设计和代码支持但未完成真实集群验收的范围；超过九不在当前契约中。任何目标变化都由协调者逐成员推进，不要求管理员手动创建 Pod 或填写 peer IP。

　　前提是现有多数派正常、Token 有效、Operator 07 已启用、目标 ordinal 的独立 server/peer 材料已存在、节点有 CPU/内存和存储供卷余量、peer DNS 与网络可达。先检查日志是否已有未完成成员操作。一次变更完成后再做下一次，不在故障期间连续上下修改目标。

### 5.2 三到五，以及一般增补方法

```bash
# 默认新装脚本已准备五节点材料；若只准备三个，用原材料目录扩展。
bash scripts/generate-demo-materials.sh .private/demo 5 extend
bash scripts/append-demo-certificates.sh .private/demo 5
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":5}}'
kubectl -n threshold-system get pods,pvc -w
```

　　新成员先以 learner 加入 Raft，再创建对应 Pod，使它从已有成员追日志。Ready 与 Match 追上 Commit 都满足后，Server 再核验并晋升为 voter；之后才推进下一个成员。看到第四个 Pod 暂时 learner 是正确中间状态，不要强行将它提升，也不要直接 scale 到五绕过协调者。

　　扩到七/九使用相同流程，把上述两个脚本的数量和 CR 目标换为 7 或 9；证书按 Pod ordinal 准备，ID 由系统分配。extend 保留原 CA 和随机密钥；append 对当前 Secret 的根和已有键做核对，通过 resourceVersion 保护仅追加缺失叶子。原 CA 私钥丢失时应使用原签发体系，不能新签另一套根伪装成“补证书”。初始三个和后续新增节点的文件/身份路径不同，由 Operator 处理，管理员不要手改。

### 5.3 缩回三和再次扩容

```bash
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":3}}'
```

　　缩容先从最高 ordinal 对应成员做 Raft remove，观察提交后的退役状态，再减一个 Pod；继续检查剩余成员健康，逐步到目标。PVC 保留，不删除旧 WAL。下次扩容重新分配未使用的 ID，可能从 [1,2,3,4,5] 变为 [1,2,3,6,7]；Pod 名仍可为 threshold-3/4，但并非恢复旧 Raft 身份。不要认为 Pod ordinal 加一永远等于成员 ID，也不要手改 status 来复用退役身份。

　　完成标准是实际 Pod 数、已提交的 voter 数、CR membership checkpoint 与目标一致，业务验证通过，日志没有仍在推进的 pending 步骤。status.membership.ids 不是 Ready Condition，仅看这个数组不够。报告中两轮 3→5→3 已验证保留 PVC UID、退役 ID 不复用、扩容中 Operator 重启能继续。

### 5.4 镜像与证书维护

　　Server StatefulSet 使用 OnDelete。改 CR.spec.image 会更新模板，但不会自动滚动旧 Pod；管理员需确认版本/存储兼容，再在多数派健康前提下一次维护一个 Pod，每个恢复后验证业务再继续。不同时删除多个 voter，不删除 PVC，不把修改模板当成升级已经完成。Operator 自己使用单实例 Recreate，升级期间业务 Raft 不应因此停止，但扩缩容协调暂时暂停。

　　节点证书采用 Secret subPath，不会自动热刷新。证书到期前需要外部签发、明确的逐成员更新方案和验收；本包的 append 只补缺键，会拒绝覆盖现有叶子，不是轮换脚本。共享 master/raft 密钥通过环境变量读取，Secret 改值也不会自动切换进程。不要在正常扩容时顺便轮换它们，否则新旧节点可能无法认证。自动续期、无损滚动轮换不属于本版本交付能力。

## 6. 调优、监测与故障处置

　　先明确调整的是每节点预算还是集群逻辑策略。max_conns、帧/Chunk 大小和 dial/TLS 超时守住的是单节点资源；增加 Pod 不会自动把这些参数变成全局配额。超时过小会误拒慢连接，过大使故障请求长期占资源；最大载荷过大会增加并发内存压力。调整启动参数后需要明确维护计划，不能假设更新 ConfigMap 立即改变已建立会话。

　　严格安全模式在不能确认最新安全事实时拒绝继续放行，换来撤销等控制面变更的严格边界；宽松模式的代价是允许一定落后窗口，不是“故障下仍同样安全”。当前包默认 strict，不以切换 relaxed 掩盖多数派故障。时间桶容忍用于时钟漂移，不替代 TLS 保密；监测 NTP 和时钟异常，而不是无限扩大窗口。

　　连接池参数需要按 App/Backend 和真实负载评估，不能为了复用率把不同安全域合为一个池。adminctl App 接口支持池相关字段，CR.runtime.apps 保留既有 Pool，不是完整池调参 API。扩容效果应同时观察吞吐、尾延迟、CPU、内存、活动连接、拨号失败和拒绝原因；本地回环压测不能代替跨节点网络结果。

　　当前 CR 没有 Server CPU/内存、反亲和、topologySpread、PDB 或 NetworkPolicy 字段。不能宣传已具备这些调度/生产保护；直接手改 Operator 所拥有的对象也可能触发冲突或被下一轮协调纠正。生产化时应先把需要持续保留的参数纳入明确契约，再由资源生成器统一声明。当前 Operator Deployment 自身已有资源预算；业务 Server 的 sizing 仍需补充。

| 观察对象 | 管理员判断方式 |
| --- | --- |
| Operator | 单实例 Ready、cache synced、协调错误、认证到期与 pending 成员步骤；没有独立 HTTP 健康接口 |
| Kubernetes | Pod Ready、重启、事件、各 PVC Bound、实际 NodePort/端点；存储供卷失败优先查环境 |
| Raft | 实际 Leader、voter/learner/退役成员、Commit/Applied、同步进度；单次公开 status 不是仲裁新鲜性证明 |
| 安全与业务 | 实际后端响应、撤销后的拒绝、路由变化后的行为、拒绝阶段；TCP 成功不是业务成功 |
| 持久化与审计 | 卷空间、磁盘错误、日志采集与留存；emptyDir 日志不能当长期审计存储 |

　　遇到多数派故障先定位剩余成员、磁盘和网络，不批量重启来碰运气。ImagePullBackOff 区分 registry EOF、认证失败、镜像不存在和架构；节点 API 正常不能证明 Docker Hub 可达。NodePort 外部失败应逐段检查节点内部、VM 到节点、relay 监听、外部到 VM；不要仅凭超时宣称 bridge 损坏，不修改业务 Service 来绕过宿主机问题。

　　Operator 遇到所有权冲突、未知 Raft 成员、旧 PVC 绑定不同 CR UID、证书不匹配或控制面不可用会停止推进并重试/要求处理。此时保留 CR、状态、日志和卷，不用 force 全面接管、不手工复制数据库、不改 status 伪造完成。删除 CR 会影响子资源垃圾回收，不能当作普通停止按钮。

　　当前没有一键备份/恢复工具。生产前需要验证一致性备份、管理员和 Secret 的保护、保留 CA 签发材料以及单节点/全组恢复流程。直接在线复制 BoltDB/WAL 文件不承诺得到可恢复快照。保留 PVC 不等于有异地备份；三个 Pod 在一台机器不等于三个故障域。

## 7. Operator 原理与源码 review 路径

　　理解实现只需沿着“声明 → 观察 → 计划 → 执行 → 再观察”这条主线。事件回调不创建业务 Pod，只把 namespace/name 入队；reconcile 从 informer 缓存取 CR 并 DeepCopy，避免改共享缓存。缓存用于高频观察，但关键写入前必须读取最新身份和 resourceVersion；Writer 的 API GET 是有意的并发/所有权检查，不是所有缓存设计都失效。

　　Build/Plan 生成期望资源和下一步动作，不直接产生副作用；Writer/控制面客户端执行动作。Kubernetes Patch 通过 API Server 校验、并发控制和持久化，不是绕过 API 直接写 etcd。Ensure 对照实际对象与期望声明，采用 Server-Side Apply 和指定 fieldManager，不默认抢占其他管理员的字段。v4 仅对已证实属于自身历史 Update manager 的特定冲突提供受限迁移；不是通用 force 接管。

　　协调者把资源操作与共识操作串联为可恢复的步骤：先保存成员 ID/checkpoint，核对证书、卷和模板；向 Leader 提交 learner；重新读取已提交成员事实；只多创建一个 Pod；观察 Ready/日志追平后提交 promote。缩容则先 remove 已提交，再少一个 Pod。这不是 Kubernetes 与 Raft 的跨系统原子事务，而是有身份、幂等请求和恢复观察保护的收敛过程。

　　成员请求 ID 绑定 CR UID、成员 ID 和动作。超时或 Operator 重启不能简单假设上次失败，需读取实际共识状态判断操作是否已经完成。ID 分配综合当前成员、退役记录和 checkpoint，避免复用。Pod 固定名称用于 DNS/证书/PVC，Raft ID 用于共识身份，两者刻意不等价。

　　App 是另一组操作：在成员稳定后读取目标 App 的当前版本，用控制面 CAS 提交声明，冲突后重新观察，不通过 ConfigMap 替代运行中配置。连接 Leader、验证 TLS、读取控制凭据的组件与纯计划分开，测试可以分别验证计划、API 行为和真正业务效果。

　　协调成功后仍会定期复查，因为当前不监听所有子资源变化，外部漂移不一定产生父 CR 事件。失败使用退避，成员步骤使用较短重新观察；这是恢复驱动，不是每次都必须重建资源。控制器只有一个 worker、一个实例，没有 Operator leader election，不能仅增加 Deployment replicas 得到控制器高可用。

| 阅读路径（完整项目中的相对路径） | 核心问题 |
| --- | --- |
| operator/cmd/operator/main.go | 哪些启动参数启用观察、资源写入、App 和成员协调 |
| operator/internal/controller/ | informer/队列/reconcile 如何串起两个操作集，取消与重试如何处理 |
| operator/internal/resources/ | CR 如何变为配置/Service/StatefulSet，Writer 如何保护 UID/版本与不可变字段 |
| operator/internal/lifecycle/ | 下一步成员动作如何规划，如何逐 Pod 执行与恢复 |
| operator/internal/runtimepolicy/ | App 声明如何映射为统一控制面调用、CAS 和 Leader 连接 |
| operator/config/crd/ 与 reports/SCALING_REVIEW.md | 用户字段契约、测试点和更细的函数 review 路径 |

　　这些路径用于对照完整源码，源码不要求管理员部署前逐行阅读，也没有复制进本交付 ZIP。详细路径以 reports/SCALING_REVIEW.md 为准。

## 8. 已验证能力和下一阶段边界

　　已有真实验收覆盖两轮 3→5→3、全节点 Mode2/Mode3 后端响应及安全拒绝、在线 App 移除/恢复、Leader 重启、扩容中 Operator 重启、PVC UID 保留和退役成员 ID 不复用。包内报告记录了实际版本、恢复后的状态和测试范围。本交付新增模板、材料生成与增补脚本另做本地检查；没有在原测试集群重复初始化，也不声称每个新环境已完成安装。

　　下一阶段仍需多宿主机故障域、网络分区、容量与长期压力、备份恢复、Token/证书轮换、调度保护和 Operator 领导者协调。当前提供的是可以按明确步骤部署、管理 App 和安全逐成员扩缩容的交付，不是无需环境验证的生产高可用承诺。Helm 暂时没有必要：CR 已是用户管理目标的入口，后续需要安装便利性时再增加 Helm，不改变网关共识与成员协调逻辑。
