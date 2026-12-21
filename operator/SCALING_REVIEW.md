# 逐 Pod 扩缩容：协调者、控制面与资源循环（2026-10-09）

## 当前边界

最新实测进展以 [SCALING_ACCEPTANCE_20261009.md](SCALING_ACCEPTANCE_20261009.md) 为准：新版 Server 已逐 Pod 升级，Operator v4 开启成员协调，真实 3→5→3、五节点动态 App/业务与 Leader 重启通过。下文“尚未在 minikube 实测”等是此前开发阶段的记录，不再表示本轮全部能力状态。

本次代码让 Operator 复用网关内置 ClusterControl gRPC 接口，协调 Raft 成员与 StatefulSet。不是直接修改副本数来模拟共识扩容，也不复制 adminctl 的业务实现。管理员仍可直接使用原控制面，但 Operator 托管成员期间，不要同时手动执行成员变更。

目标副本数支持 3、5、7、9。初始三个 voter 必须能并行启动以形成多数派，仍保留 Parallel；后续扩缩容每轮只增加或减少一个 Pod，不开放 Kubernetes scale 子资源或 HPA。StatefulSet 的 OnDelete 保持不变，本次不自动升级已有 Pod。PVC 在缩容时保留。

本机协调者测试完成了 3→5→3→5、提交后响应丢失、每轮重建协调者、证书缺失拦截、缩容健康门槛与反向修改目标。真实 Server 五进程测试验证了 gRPC 成员查询认证、learner、晋升、Leader 崩溃和配置共识。**这些不等于已在 minikube 实测 Operator 扩缩容**。后续 Operator v3 已部署并通过动态 App 验收，但没有启用 -membership，新 Server 未部署，副本数不变；详见 RELEASE_20261009.md。

## 先看一条扩容链路

用户把 CR 的 replicas 从 3 改为 5。Controller 取缓存中的最新 CR，调用 lifecycle.Reconcile；后者重新读取父资源身份和 generation，读取 StatefulSet、逐 Pod 状态和经过管理员认证的 Leader 成员视图。Plan 只选本轮的一步，Reconcile 执行后入队等待下一轮。

首先在 status.membership.ids 持久化第四个 Pod 的 Raft ID。没有提交 learner 前，不增加 Pod。核验证书、公共模板和保留卷身份后，调用已有 ChangeMember(add-learner)，将第四个成员提交到 Raft。下一轮看到 learner 确实存在，才用 Writer 将节点配置/证书投影准备好，把 StatefulSet 从 3 调到 4。StatefulSet 控制器创建 threshold-3，Operator 自己不直接创建 Pod。

第四个 Pod Ready 还不够，Leader 报告的 Match 必须追上本次观察的 Commit；服务端执行 promote 时还会再次检查日志进度。确认该成员已经是 voter，且现有 Pod 就绪后，才分配第五个 Pod 的身份。然后重复相同流程，使副本数从 4 变为 5。不存在一次把三个 Pod 改成五个的写入。

## 缩容与反向变更

从 5 改为 3 时，先检查准备保留的 Pod 都 Ready，将最高序号成员的退役意图和 PVC UID 持久化，再提交 remove。如果该成员是 Leader，先持久化转移目标，再请求领导权转移；RPC accepted 不是完成，必须重新读取已验证 Leader 的成员视图，确认领导权已转到保留成员才能 remove。下一轮确认成员已移除并记录检查点，才把 StatefulSet 从 5 减到 4。等待最高序号 Pod 实际消失后，再记录检查点、缩短身份映射并完成退役。Operator 没有 Pod/PVC delete 权限；Pod 减少由 StatefulSet 控制器落实。

用户在扩容途中改回 3 时，未提交的身份计划可以取消；已经登记的 learner 必须先 remove，再降低 Pod 数。缩容途中重新扩容时，也要等待退役 Pod 消失，不能把仍在终止的旧进程当成新成员。

Raft 成员 ID 不可复用。status 的数组下标是稳定 Pod 序号，数组值是 Raft ID，例如再扩容可能为 `[1,2,3,6,7]`。新 ID 大于本轮成员、退役墓碑和已保存身份中的最大值。序号相同不代表共识身份相同。新增身份使用 `./data/members/<ID>/` 下独立的 fingerprint、WAL、portrait 和 raft 路径，避免复用保留 PVC 时加载退役 Raft 或旧本地管理员状态；初始三个身份保持原路径兼容。

## 为什么不是 Writer 同步调用控制面

Writer 只生成、核验、提交 Kubernetes 对象。runtimepolicy 管动态 App。lifecycle 位于它们上方，决定何时允许变更资源、何时调用共识接口。它们没有互相回调关系。

当前 Controller 在成员步骤未完成时先等待，成员流程收敛后才执行 App 策略协调；因此一次 CR 同时包含扩容和 App 修改时，App 不承诺先于扩容完成。这是首版明确的顺序，不是跨系统事务。如果迁移因证书或节点健康阻塞，App 声明也会等待；紧急安全操作仍可直接走已有控制面。

## 可恢复性与安全门槛

status 保存身份映射、PVC 实例绑定和持久化退役意图，不把“RPC 返回成功”当作唯一进度证据。有未完成退役时优先恢复该操作，再按新 spec 决策；阶段不是无条件重放指令，每次仍核对实时 PVC/StatefulSet/Pod 和 Leader 成员视图。请求 ID 由 CR UID、成员 ID、动作生成，同一生命周期重试可以复用 Raft receipt。响应丢失、Leader 改变、Operator 重启时重新观察，不盲目重发一整组步骤。

### 退役 write-ahead intent 与卷实例（2026-12-09）

`status.membership.volumes` 按 Pod ordinal 保存 PVC 名称、UID 和绑定 PV 名称。CR UID 标签只识别集群归属，不能区别同名 PVC 的两次创建。首次观察后写入绑定，后续发现 PVC 缺失、删除中、UID 替换或已记录的 PV 改变时停止自动推进，不接管替换卷。Writer 在提交资源之前还会实时核对这些绑定，避免缓存中的旧 UID 放过替换。

`status.membership.retirement` 是有界的持久化操作记录，不是另一个本地 WAL 文件，也不替代 Raft 的 WAL。记录 operationID、CR/StatefulSet UID、成员 ID、ordinal、原身份布局、卷 UID/PV、发起 generation、转移目标和阶段。它只保留当前/最近一次退役，已完成成员历史仍由 Raft 的退役 ID 墓碑承担。

阶段依次为 Prepared、必要时 Transferring、MemberRemoved、PodStopped、Retained。Prepared 在任何移除动作前落盘；转移目标也先落盘。MemberRemoved 只在查询确认成员已移除且有退役墓碑后记录，它同时授权后续工作负载缩容。PodStopped 在实时确认旧 Pod 消失后记录，随后释放旧身份映射；即使映射写入成功但响应丢失，也能识别已缩短布局继续完成。每次 status patch 携带父对象 UID/resourceVersion，写失败立即结束本轮，不执行后续副作用。

退役一旦开始，即使用户把目标副本数改回去，也先完成旧成员退役，再为同一 ordinal 分配新的 Raft ID。保留卷 UID 不变，新成员使用其独立 member-ID 数据目录。不把新 generation 当成撤销已提交退役的依据，也不靠 PVC 名称推断执行进度。

当前策略是 Retain：不自动删除 PVC，不自动换卷。未来若添加删卷/换卷，必须增加独立阶段、目标 UID、带 UID 前置条件的删除，以及对原 UID 确实消失的确认；不能直接把 Retained 改成“删名字”。本次并未开放这些破坏性运维接口。

领导权转移由 ClusterControl.TransferLeader → Node.TransferControlLeader → Group.TransferLeadership 进入真实 etcd/raft。服务端核验当前 Leader、成员配置版本、没有待处理 ConfChange，以及目标是活跃且追平的 voter。无法安全转移时等待/重试，不在 Operator 中回退成直接移除 Leader。该 RPC 受现有管理员认证保护。

这不是 Kubernetes/Raft/CSI 的跨系统事务。管理员强制改 status、手动删卷或存储系统丢失数据不能由检查点自动修复；检测到实例不一致时停止并要求人工恢复。依然要求一个可写 Operator，不把此日志当作多 Operator leader election 的替代。

Review 路径：`internal/lifecycle/reconcile.go` 接入恢复优先级；`journal.go` 定义检查点与退役执行；`internal/resources/ensure.go` 核对卷实例；`internal/runtimepolicy/grpc.go` 发送转移 RPC；根模块 `server/consensus/transfer.go` 驱动真实 Raft。CRD 中的 status schema 必须一并升级，否则 API Server 会裁剪新字段。

每次写入前检查父资源 UID、generation、删除状态；status 使用 resourceVersion 进行 CAS。Kubernetes 与 Raft 仍不是原子事务，检查后声明也可能改变，下一轮继续收敛。本版要求一个可写 Operator 实例，没有 leader election、分布式事务或成员调度锁。

扩容前检查引用 TLS Secret 的材料完整性、证书/私钥匹配、CA 链、有效期、业务 SAN、peer SAN 与 serverAuth/clientAuth，以及叶子公钥独立性；不生成 CA，不输出私钥，不隐式替换证书。保留卷必须属于同一 CR UID。未知成员、核心 voter 丢失、异域成员端点等情况停止自动推进，不能靠删除数据或改配置覆盖身份来恢复。

Readiness 和 Match 是观察，节点可能随后崩溃；健康门槛不能承诺消除后续故障。真正成员变更仍由 Raft 旧多数派提交，promotion 仍由服务端校验。没有多数派时停止操作，不回退单机模式。

## Review 顺序

### 成员配置版本（2026-11-26）

`GetMembership.conf_version` 是最近一次已应用成员变更的日志索引，而不是当前 Commit/Applied、Kubernetes generation 或 App 版本。成员变更 apply 时在同一 Bolt 事务内更新版本、ConfState、回执和 applied 标记；快照携带该版本，重启和接收快照后恢复。老库/老快照没有标记时从成员回执的最大索引恢复；没有成员回执则从 0 开始，Operator 必须先读取实际视图，不猜测版本。

Operator 将本轮视图版本绑定到 `Step.ExpectedConfVersion`，成员 RPC 显式携带 `expected_conf_version`（0 也是有效版本）。服务端在 Group 的同一锁内先查稳定 request ID 回执，再检查 Leader、未完成成员变更和预期版本，匹配才提议；版本不匹配不追加该请求的 ConfChange。expected 不是去重摘要的一部分，同动作在重读版本后仍可命中原回执；换动作/身份/端点却复用 request ID 则拒绝。

冲突返回 `code=conf_version_conflict`；连接器将其转换为正常 Pending，结束旧计划，约两秒后重读 CR、K8S 及 Leader 成员视图再决策。CR spec 不因冲突而修改，不在连接器里替换版本盲目重发。版本不是 CR 中另一份可写权威状态，也不覆盖 Pod Ready、追平、卷身份等校验。

升级须先暂停成员运维并升级所有 Server，再升级 adminctl/Operator；旧客户端没有 expected 时新 Server 拒绝，旧 Leader 没有版本字段时新客户端拒绝自动降级。混合旧新 Server 阶段不承诺成员版本语义：旧进程不认识新快照字段，不能继续进行成员变更。内部未带版本的 `Group.ChangeMember` 仅保留低层调用/兼容测试入口；外部管理 RPC 统一走 `ChangeMemberAt`。

这套 CAS 只约束成员配置，不是 Raft 防脑裂机制，也不是 K8S 与 Raft 的跨系统事务，仍要求单个可写 Operator。

本次验证：Operator 全量 `go test ./...`；共识、Node、gRPC、adminctl、protobuf 相关回归；新增版本测试的 consensus race，以及 lifecycle/runtimepolicy race；相关 go vet 均通过。新增用例覆盖相同版本并发决策、过期请求拒绝、同 ID 换动作拒绝、回执优先于旧/新预期版本、普通业务写入不推进成员版本、数量回到原值但版本前进、旧库回执迁移、learner 实际快照追赶、重启换 Leader 保留版本，以及 Operator 冲突后重新读取视图。真实三／五 Server 多进程回归包含 adminctl 成员扩缩容、故障切换、动态配置与业务检查；公共 RPC 缺版本/错版本被拒绝且成员视图不变。未部署 Kubernetes、未升级镜像，不将多进程验证写成新版 Operator 的 K8S 验收。

1. `cmd/operator/main.go`：`-membership` 必须同时有 `-apply` 和控制面凭据，默认不启用。
2. `internal/controller/controller.go`：NewWithCoordinator → reconcile → 正常等待的两秒重新观察；status-only 更新不制造自循环。
3. `internal/lifecycle/reconcile.go`：读取真实状态 → Plan → 只执行所选步骤；guard、status CAS 与外部副作用边界。
4. `internal/lifecycle/plan.go`：不做 I/O 的阶段选择；从 3→5 例子逐轮看返回值，不先钻 Kubernetes API 细节。
5. `internal/runtimepolicy/grpc.go`：按持久化身份逐 Pod 发现 Leader，复用 TLS/Token、GetMembership、ChangeMember；不再假设 ID 等于序号加一。
6. `internal/resources/bootstrap.go`、`build.go`、`ensure.go`：成员映射、Join、新数据目录、单 Pod 数量变化与原有资源所有权检查。
7. 主项目 `pkg/proto/cluster.proto` → `server/grpc/cluster_control.go` → `server/consensus/membership.go`：新增管理员查询视图，不另建一套成员写接口。
8. `internal/lifecycle/*_test.go`：对照响应丢失和缩容再扩容的动作序列。

## 集群实测前需要准备什么

启动参数为 `-in-cluster -namespace threshold-system -apply -runtime-credentials /etc/threshold-control -membership`。凭据目录仍为 `<root>/<namespace>/<cluster>/{ca.crt,token}`，管理员 Token 必须有效。新增 Secret get、Pod get 和 CR status patch 权限；不需要 Secret list/watch 或 Pod/PVC 删除权限。不要在升级后仍沿用旧 Role 或旧 CRD。

先升级 Server 镜像以支持新增 GetMembership，逐个确认原三个节点恢复正常；本次不提供自动滚动升级。然后为 threshold-3、threshold-4 准备独立的 server/peer 证书和私钥，并补到引用 TLS Secret，保留旧节点材料。peer SAN 覆盖 `<cluster>-N.<cluster>-peer`，业务 SAN 覆盖 `<cluster>-client.<namespace>.svc.cluster.local`。配置、凭据、存储和镜像均使用测试环境资源。

部署新单实例 Operator 后，先保持 replicas=3 验证成员映射与控制面认证，再提交 5。观察第四个 learner 登记、第四个 Pod Ready/追平/晋升，再观察第五个，验证新增 Pod 的真实业务与动态 App 行为。之后测 5→3→5，确认旧 PVC 保留、新 Raft ID 不复用，并做中途 Operator 重启与 Leader 变化测试。未通过这组实测前，不将本版称为云原生扩缩容验收完成。

2026-10-09 只读集群检查：API 五项请求均 200，minikube Ready；三个 Threshold、Operator 和后端 Pod 均 Ready，容器重启计数均为 0。CR generation=4、replicas=3、无 membership status；Operator 参数只有 `-apply`，两种镜像仍为此前固定 digest。检查没有修改资源。
