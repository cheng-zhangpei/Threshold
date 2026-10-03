# 共识改造 Step 1：持久化 Raft 内核与 Node 控制面入口

作者：程章培  
组织：第十一研究室 · 算力基础设施安全组  
日期：2026-10-02

> 本文保留 Step 1 当时的边界与测试记录。当前 Server 已接入真实多进程控制面，且已新增 peer transport、磁盘日志压缩和部署探针；请以《共识改造-Step2-真实控制面与云原生接入基线》为当前实现说明，不要将下文“尚未接入”误读为最新状态。

## 1. 本轮交付边界

单机基线已经提交并推送至 `main`，提交为 `877bfd9`，包含统一执行层、外部 RuntimePlugin、运行时控制面和异步 Portrait 加固。提交前执行了 `scripts/test_portrait.ps1 -Full`：相关包 race/coverage、全仓库 Go 测试和 go vet 全部通过。证书、运行数据库、数据备份、IDE 文件、临时文件和构建产物没有纳入此次提交。

本轮随后新增 `server/consensus`，使用官方 `go.etcd.io/raft/v3 v3.6.0`，实现一个 Raft Group 的持久化、确定性资源状态机、提交回执、成员变更、ReadIndex 和恢复。Node 增加了可选共识依赖与统一控制面入口。

**当前并没有将现有 Server 切换到多副本模式。** main 尚未装配 Group，现有 App/指纹/管理员 gRPC 方法仍走原来的本地实现，adminctl 尚未新增集群成员管理命令。新内核是接入这些业务操作的第一步，不能据此宣称现有网关已经支持集群一致性或 Kubernetes 多副本部署。

测试中的三个副本运行真实 Raft 库，使用三个独立 BoltDB 文件，但副本间消息由可控的进程内测试传输投递；这不是三个独立 Server 进程的网络端到端测试。另有子进程直接退出的磁盘恢复测试。

## 2. 共识应复制什么

首期只建立一个 Group，不引入分片或跨 Region 路由。资源命名空间预留为 `app`、`fingerprint`、`admin`、`device_auth`、`runtime_config` 和 `cross_app_policy`。当前命名空间只是资源状态机的约束，**不代表对应业务 RPC 已接入，也不代表 Value 已经过 App/指纹的业务结构校验**。这些校验必须由下一阶段资源层完成。

指纹注册、撤销和认证模式属于确定的管理员事实；应用范围、后端、跨应用规则及运行时安全配置属于需要各副本共同执行的策略；管理员凭据需要复制的是一次生成的密码哈希和账户事实，而不是让每个副本重新运行 bcrypt。操作所需时间戳、随机标识和密钥材料也必须在提案之前生成一次。

不复制 TCP/TLS 会话、fd、字节流、连接池、请求响应、普通运维日志、运行中的插件进程和 Portrait 的原始观察窗口。CA 私钥不在允许的资源命名空间中，证书分发与轮换应独立设计。Portrait 告警是否转成集群阻断事实，后续需要单独定义证据、TTL 和解除语义。

## 3. 内核的关键保证

### 3.1 持久化与提交

`Group` 使用互斥锁串行访问非线程安全的 RawNode。一次 Ready 中的日志覆盖、追加和 HardState，通过一个 Bolt 事务提交并同步到磁盘，然后才允许对应消息进入出站队列。不能先向其他副本承认日志或投票，再尝试保存。

已提交条目通过资源状态机应用。资源变更、请求回执、applied index 和 applied term 在同一个事务中持久化；成员变更则将 ConfState 和 applied marker 同时保存。事务失败使副本进入失败状态，不继续报告健康或输出待发送消息。

`Propose` 返回的成功回执意味着条目已提交并在接收请求的副本本地持久化应用，不只是进入 leader 的日志。它不意味着所有 follower 都已经应用，更不意味着尚未接入的 Runtime/指纹内存结构已经更新。

### 3.2 版本、幂等与超时

每个资源有自己的 Version；创建期望版本为零，后续变更必须携带当前版本。并发修改同一版本时只有一个成功，其他条目提交为 `version_conflict` 回执。删除保留递增版本的 tombstone，避免过期创建请求将已经删除的策略复活。

RequestID 与序列化命令摘要形成幂等边界。同一个 RequestID、同一个命令再次提交，返回原始回执，不重复修改版本；同一个 ID 换成不同命令会被拒绝。业务请求和成员变更使用不同回执命名空间。

超时只表示调用者没有在期限内收到结果，不是事务回滚：条目可能在超时后提交，也可能在 leader 变化时被覆盖。客户端必须保留 RequestID，使用相同请求重试或查询回执，不能重新生成 ID 然后假定第一次没有发生。磁盘 I/O 期间持锁，context 不提供中断 fsync 的硬实时保证。

### 3.3 ReadIndex 与分区

`ReadResource` 只接受当前 leader 的管理读，发起 ReadIndex，并等待该副本应用到获得的安全索引后才读取资源。缺少多数派响应时会等待或超时，而不是因为本地还记得 leader 身份就返回旧配置。

`LocalResource` 明确是本地陈旧读，只用于本地物化、恢复核对及测试。它不能直接作为分区情况下的授权新鲜度证明。后续数据面采用每次确认、可验证服务门禁还是有限旧策略服务，需要另行权衡性能与撤权时效，不能用一个 epoch 相等代替 quorum 证明。

### 3.4 成员变更

`ChangeMember` 使用单次 `ConfChangeV2`，不是直接编辑内存 peers 数组。新增节点首先作为 learner 加入，只有其 Match 已追到当前 Commit 才允许晋升为 voter；不存在的成员和最后一个 voter 不允许删除。

一次只允许一个成员变更在途；gate 既检查内存状态，也检查未应用日志里的配置条目，以覆盖重启和换主。成员变更需要旧配置的多数派提交，不能靠移除失联节点来绕过已经丢失的多数派。

Bootstrap Peers 只用于空数据库启动。重启时从持久化 ConfState 恢复，改变启动 Peers 不会覆盖已经提交的成员关系。动态成员的 endpoint、身份授权及真正的加入流程尚待传输/控制 API 集成，不在当前内核中猜测。

### 3.5 恢复与快照

重启时，使用已持久化资源和回执，在 applied index/term 与 ConfState 上构建恢复检查点；保留已持久化但未应用的日志后缀，让已提交后缀重新应用。数据库中的 GroupID/NodeID 必须与当前配置一致，防止误挂其他节点的数据目录。

达到 SnapshotEvery 后，对内存日志创建带资源、回执和成员状态的快照并 compact。落后 follower 可以接收该快照，再追平后续日志。传输必须在实际发送结果确定后调用 `ReportDelivery`，让快照和不可达节点的状态机继续推进。

**首期磁盘日志仍完整保留，未做物理 compact。** 回执、tombstone 和快照数据也没有全局容量/保留期管理。不能以此作为已完成长期运行资源治理的证据；尤其禁止在没有安全检查点和 dedup 保留协议时直接删除历史日志或回执。

## 4. Node 边界和后续接入顺序

`node.Config.ControlPlane` 是可选装配项。成功构造的 Node 拥有 Group 生命周期，Close 先关闭 Group，再关闭共享 Runtime。未装配时，控制面入口返回 `ErrConsensusDisabled`，不会伪装成已经复制成功。

入口包括 `MutateControl`、`ReadControl`、`ChangeControlMember` 和 `ControlStatus`。本轮验证了这些入口的提交、读屏障、最后 voter 保护和幂等关闭，但它们不自动改变 Runtime 路由或指纹树。

下一阶段应先装配带认证、GroupID 检查、消息大小/队列预算及重试策略的节点传输，再接入管理员认证和资源 API。Raft 服务必须先启动以便选主和同步；不能等多数派可用才允许 Raft 节点通信。管理写入必须等待共识，数据面 readiness 还必须等待本地物化完成。

现有 `RuntimeConfigManager` 会先 Reload 本地 Runtime，再通过本地 CAS 保存。不能简单把它的 VersionedStore 换成 Raft 后就称为复制成功，否则提案未提交时已经改变本地策略，而且 follower 没有收到等价物化。应拆为校验/准备、确定事实提交、本地物化三个阶段；插件 Configure 等外部副作用不能放进确定性 reducer。

现有指纹注册使用业务 WAL 再更新内存。这份业务 WAL 与 Raft 日志不是同一个含义，不能把 WAL 文件做文件同步就替代共识。下一阶段需要定义已提交指纹事实到持久化存储、内存树及其 applied marker 的恢复关系。

管理员初始化的一次性口令、bcrypt 随机盐、TokenStore 本地加密密钥也需要重新安排。尤其不能直接复制一个使用本地密钥加密的 token blob，然后假设其他副本能解密。已有单机登录流程继续保持原行为，尚未完成上述迁移。

## 5. 测试与 Review 路径

| 测试 | 本轮验证内容 |
| --- | --- |
| `TestThreeReplicasCommitDedupConflictAndDelete` | 三副本提交、回执重试、版本冲突、删除 tombstone、防过期复活、拒绝 follower 写入 |
| `TestPartitionMinorityCannotAcknowledgeMajorityElectsAndHeals` | 隔离旧 leader 不确认写入，多数派选主成功，恢复后收敛并覆盖旧 leader 未提交日志 |
| `TestConcurrentCASExactlyOneWinner` | 32 并发提案竞争同一版本，恰好一个成功，副本一致 |
| `TestRestartAndLaggingFollowerSnapshot` | follower 停机期间继续写入，恢复后快照追平；全部副本重启后继续提交且回执保留 |
| `TestConfChangeLearnerCatchupPromotionRemoval` | 不允许直接添加 voter，learner 加入、追平晋升、移除成员及重启后成员状态恢复 |
| `TestReadIndexRequiresQuorum` | 正常 quorum 读成功，隔离旧 leader 不能直接返回本地旧状态 |
| `TestRecoveryDurableCommittedButNotAppliedSuffix` | 日志与 Commit 已保存、应用未执行的崩溃边界，重启后补齐应用和回执 |
| `TestProcessCrashPreservesAcknowledgedWrite` | 子进程在成功写入后直接退出，不执行 Close，重启仍有资源及回执；不宣称断电测试 |
| `TestValidationIdentityAndStorageFailureStopReplica` | 节点身份误用、未授权资源、磁盘失效保护 |
| `TestCorruptRecoveryMetadataFailsClosed` | applied marker 长度损坏、已提交成员元数据缺失、Commit 超出日志尾部时拒绝恢复 |
| Node 控制面测试 | Node 提交/读取入口、last voter 保护、未装配不假装复制、关闭所有权 |

阅读建议：先读 `server/consensus/command.go` 的命令和回执语义，再读 `disk.go` 的 saveReady/apply/load，随后看 `group.go` 的 Ready 循环、Propose、ReadResource 和 ChangeMember，最后看 `server/node/controlplane.go` 与故障测试。这样可以先看清安全不变量，再看接口装配。

重复验证脚本：`powershell -NoProfile -File scripts/test_consensus.ps1 -Repeat 5 -Full`。测试结果应以该次执行输出为准；不将官方库自身的测试覆盖率归入本项目。现有单机业务回归必须继续通过。

2026-10-02 最终执行上述脚本，退出码为 0：共识与 Node 测试启用 race 重复 5 次通过，全仓库 Go 回归通过，go vet 通过。此次自身包 statement coverage 为 consensus 74.8%、node 69.9%；覆盖率并不代表穷尽故障组合或完成生产部署认证。

尚未覆盖的交付条件包括：三个真实 Server 进程的认证网络传输、adminctl 成员管理、真实 App 路由/指纹准入随提交变化、管理员在各副本上的登录一致性、节点传输队列背压、磁盘空间耗尽/损坏与长期日志回收，以及 Kubernetes 实际部署。只有补齐这些才可以谈本项目多副本端到端成功。

## 6. 上游依据

使用 [etcd-io/raft 官方实现与集成说明](https://github.com/etcd-io/raft/tree/v3.6.0)，不自行重写选主、复制和配置变更算法。应用侧仍必须正确实现持久化、传输、状态机应用和服务边界；使用成熟库不等于自动获得这些保证。
