# 共识改造 Step 2：真实控制面与云原生接入基线

作者：程章培  
组织：第十一研究室 · 算力基础设施安全组  
日期：2026-10-03

## 1. 本轮结论与边界

　　本轮不再停留在进程内三份 Raft 状态。Server 的实际启动路径已装配一个持久化 Group，管理员 gRPC 接口经 Node 提交事实，副本从已提交状态物化 App、安全 Runtime、设备树、管理员凭据和 Token。测试启动三个真实 Server 子进程，使用真实 adminctl、网络端口、独立数据库、HTTP 后端和 Mode3 TLS v3 数据链路，检查配置修改确实改变业务行为。

　　现在可以进入 StatefulSet、部署清单和 Operator 的开发与验证阶段。“接入基线”不表示已经完成 Kubernetes 实机验证、长时间压力测试或全部安全一致性语义审计。当前只有一个 Group；没有分片、跨 Region 路由、TCP 会话复制、自动扩缩容、跨集群灾备或 Byzantine 容错。正式 Word 文档与之前交付包仍是历史单机版本，本轮只新增实现说明，不将旧交付包误报为集群版。

## 2. 启动与运行顺序

　　`cmd/server/cluster.go:startConsensus` 打开各副本自己的 `distributed.data_dir/raft.db`，验证数据库内的 group/node identity，并启动独立的 peer HTTP/TLS 服务。首次建立集群时，由完全一致的初始 voter ID 集合 bootstrap；一旦磁盘已有状态，ConfState 才是成员关系的权威，修改 YAML 不能重置已提交成员关系。新加入的空副本配置 `join: true`，不得自行 bootstrap 第二个 Group。

　　Raft peer 通道必须在尚未形成多数时就能通信。gRPC/Listener 端口可先绑定，但业务准入与管理员操作受 quorum/materialization gate 限制。只有取得 quorum barrier 且本地已完成策略物化后，readiness 才返回成功。不能先等所有 Pod Ready，再允许它们交换 Raft 消息，否则冷启动将互相等待。

　　Security Runtime 在现有启动路径中仍先于 Group 构造，外部插件的启动就绪检查失败会使进程启动失败。本轮没有把插件管理重写为独立容错控制器；部署应先保证插件依赖可达。这属于后续插件/控制面恢复边界，不能理解为 Raft 会复制插件进程或保证其可用性。

　　初次选出的 Leader 将启动配置中的 security_runtime 文档提交成 `runtime_config/current`；副本不自行产生各自的权威配置。已经存在的已提交配置优先于本地 YAML。不同副本应使用一致的启动安全配置，不要依赖“哪个 Leader 先当选”来选择不同策略。已有单机管理员或指纹数据切换到一个空 Group 时会被明确拒绝，避免未经确认的隐式导入；正式迁移工具尚未实现。

## 3. 控制面究竟复制哪些事实

| 事实 | 当前来源与落点 | 已实现的边界 |
| --- | --- | --- |
| App、后端、路径、跨 App 规则、字段过滤与 RuntimePlugin 配置 | 版本化完整 `runtime_config/current` 文档 | App CRUD 最终修改同一份文档；CAS 是文档版本，不是每个 App 各自版本 |
| 设备注册与撤销 | `fingerprint/<UUID>` | 已提交集合替换本地树与持久化缓存；删除保留 tombstone |
| 管理员账户 | `admin/primary` | Leader 一次生成 bcrypt 哈希，复制哈希和账户事实，不复制明文密码 |
| 管理员登录 Token | `admin_token/<token>` | Token、时间与到期事实提交一次；各副本用自己的本地 AEAD key 加密缓存 |
| 设备认证模式记录 | `device_auth/<UUID>` | Set/Get/List 的元数据可复制；不等于已实现逐设备强制切换 TLS/dynamic_key 协议 |
| Group 成员和新成员地址 | ConfChangeV2、ConfState、内部 `_member/<ID>` | 地址与成员变更在同一条目内提交；移除地址保留 tombstone |

　　跨 App Token 本身是基于已提交策略与共享 TokenSecret 的无状态 HMAC 凭据，当前不需要每次签发都追加一个 Raft 条目。TokenSecret/TTL/白名单的配置由完整 Runtime 文档同步。管理员登录 Token 是有状态的另一套凭据，不能将两者混为一谈。

　　不复制普通日志、画像原始历史和本地异步观察窗口、TCP/TLS 会话、业务字节流、连接池、插件执行进程、CA 私钥。设备撤销或策略修改对已经 OPEN 的 Stream V1 连接是否要立即断开，属于后续安全语义讨论；本轮测试证明的是新连接准入和 HTTP 操作的受控行为，不宣称无缝迁移存量会话。

## 4. 一次配置修改如何改变网关

　　管理员先通过现有 Token 认证。集群模式下，认证会先取得 quorum/materialization barrier，并确认 Token 确实存在于该 Group 的已提交资源中；仅有本地可解密的旧 Token 不能成为集群管理员凭据。App 修改进入 RuntimeConfigManager，进行结构校验、一次性序列化和文档版本检查，再调用 Node.MutateControl 提交命令。Follower 不透明转发写入，而是明确拒绝；调用者应先通过 ClusterControl.GetStatus 发现当前 Leader。

　　Group 将 Ready 中的日志与 HardState 放入同一个 fsynced Bolt 事务。对应消息只有在持久化成功后才能离开副本。多数提交后，资源、版本、回执、applied index/term 在一个事务中应用。成员条目同样原子保存 ConfState 和地址事实。磁盘或应用失败是副本的终止性错误，不允许继续以健康身份参与通信。

　　Leader 上的配置管理器在提交后尝试本地 Runtime 发布；其他副本由 Cluster 的后台物化任务安装完全相同的配置字节。物化成功才推进 serving applied index。新的准入请求等待 quorum barrier 和本地 publication，不在请求 goroutine 中执行慢插件 Reload，也不无限等待后台互斥锁。目标后端切换测试同时检查了三个真实节点的实际响应由 BACKEND_A 变为 BACKEND_B，而不只是检查数据库内容相同。

　　RuntimePlugin 的 GetInfo/Configure/GetStatus 是本地外部依赖调用，不是确定性 Raft 状态机的一部分。纯配置校验在提交前完成；远端激活失败仍可能发生在提交后，此时错误可能是“已提交但本地应用失败”，节点不能 Ready。当前恢复方式是修复外部依赖后重试物化；不具备跨节点插件激活事务或自动回滚协议。管理员 gate 也依赖物化，因此不应将这条路径当作完整的坏插件配置自救控制器；其恢复 API/控制面独立性需要后续专门完善。

## 5. 读取、分区和失败

　　ReadIndex/barrier 是当前已实现的准入机制，不依赖本地缓存的 Leader ID、Term 或 epoch 自行判断“足够新”。Leader 发起 quorum-confirmed ReadIndex；Follower 请求已观察到的 Leader，取得安全索引后等待自己完成相应的本地应用。失去多数的旧 Leader 和失联 Follower 都不能靠本地旧设备树继续通过新准入。

　　取得 quorum 确认后，barrier 只读取 BasicStatus 中的 applied index，不为每个请求复制完整资源集合。全量资源快照用于后台实际物化与快照传输，不应进入普通准入的每次读取路径。

　　HTTP Runtime 在每次 Process 前执行 gate；Mode2 EstablishConnection、Mode3 Legacy 和 v3 Node 准入也接入该边界。已经打开的双向 TCP 会话不因每个 Chunk 再进行一次 ReadIndex；Chunk 不是业务操作。后续应再讨论授权线性化点、并发撤权窗口、存量会话与画像阻断语义，本轮不宣称这些问题已全部解决。

　　核心回执中的成功意味着日志已提交并在接收写入的 Leader 本地持久化应用，不意味着所有 Follower 已物化，更不代表后端业务事务成功。超时不是回滚。核心支持相同 RequestID/相同事实重试；成员管理 RPC/CLI 公开 RequestID。现有 App、指纹、登录 RPC 尚未给调用者公开统一的幂等 RequestID，超时后应读取版本与实际状态进行确认，不应宣传所有业务 API 都具有端到端 exactly-once。

## 6. 快照、日志压缩和恢复

　　每到快照阈值，Group 从已原子持久化的资源与回执创建内存传输快照，压缩内存日志，再在事务中删除磁盘 applied prefix。重启时，用 durable applied term、ConfState、资源和回执重建 checkpoint，保留并回放 fsync 后但尚未应用的日志后缀。日志压缩不会删除未应用条目；收到快照时原子替换资源和回执，并替换旧日志，再追加 Ready 的新后缀。

　　Bolt 删除条目后回收页，但不会自动缩小数据库文件。回执与 tombstone 暂不设自动过期，以保留重试/防复活语义，因此总状态不是恒定大小。peer 单条接收上限为 64 MiB，快照目前整块编码/传输；大规模设备与长期凭据积累需要分块快照、容量告警和回执保留策略，不能无限扩大到这个上限之外仍宣称可正常追赶。

　　测试覆盖进程直接退出和 SIGKILL 风格的终止，不模拟真实断电、存储控制器丢写、文件系统故障注入或跨机房灾难。磁盘 fsync 期间仍持 Group 锁，context 不提供硬实时中断 fsync 的保证。备份、灾备恢复、majority 永久丢失的重建工具还未交付。

## 7. 成员管理与地址

　　新增副本先作为 learner，不增加投票 quorum。只有 Leader 判断 learner 的 Match 已追上 committed index，才允许 promote；不能直接把未知节点加入 voter。每次只允许一项成员变更，pending gate 同时检查内存状态和尚未应用的日志，重启或换主不能绕过。移除必须取得旧 quorum，不能移除最后一个 voter。

　　新成员的 advertised host:port 通过 add-learner 同步到各副本，不必逐个改老节点 YAML。首次 bootstrap peer 地址仍由配置提供，应使用稳定 DNS；本轮没有单独提供原有节点地址更新接口。删除的 numeric ID 不允许再次加入，防止旧身份被复用。替换永久丢失的副本应使用新 ID，而不是清空旧库强行 bootstrap。

　　启用 StepDownOnRemoval：若移除的是现任 Leader，它在应用成员条目时立即退位，停止阻碍剩余 voter 重新选举。库当前默认值不提供这个行为，不能省略该选项。测试同时覆盖内核与真实 Server 经 adminctl 移除现任 Leader 后继续访问实际后端。

```text
adminctl cluster status -server <gateway-grpc>
adminctl cluster add-learner -server <leader-grpc> -id 4 -endpoint <new-peer-host:7001> -request-id add-node-4
adminctl cluster promote -server <leader-grpc> -id 4 -request-id promote-node-4
adminctl cluster remove -server <leader-grpc> -id 4 -request-id remove-node-4
```

　　ChangeMember 需要现有管理员 Token，GetStatus 是发现信息而非 freshness proof。成功日志包含 committed index；超时重试必须保留相同 RequestID、action、ID 和 endpoint。Operator 不能把 StatefulSet replicas 数字变化直接当作 Raft 成员变更完成：应先准备新实例、注册 learner、等待追赶、promote，再结束扩容；缩容先提交 remove，再删除实例。Operator 本身尚未实现。

## 8. Peer 通道与资源预算

　　生产 peer 通道采用 TLS 1.2+、强制验证双向证书、共同 CA、长度至少 32 字节的集群 Secret，以及 group_id 校验。peer 证书同时需要 serverAuth/clientAuth EKU，SAN 必须匹配 advertised DNS。Secret 由 `secret_env` 引用环境变量，不硬编码到 YAML。开发明文模式需要显式开关，且 listen/所有 peer 必须为字面量 loopback 地址；不能用于 Kubernetes Pod IP 通信。

　　每个 remote peer 使用独立、有界的发送队列和 worker，慢 peer 不会阻塞整个 tick loop。接收消息检查 From/To/已知 peer，并拒绝外部 MsgProp、MsgHup、MsgBeat；管理事实必须由 Node 的控制面入口产生。消息体有上限，认证后的 Raft body 与 barrier 分别有并发预算，避免一类请求占满另一类容量。peer_timeout_ms 默认 5000，允许 1000–60000；快照大小与网络速度要与超时一起评估，不能照搬仅适合 loopback 的极短超时。

　　这些保护不构成 Byzantine 认证协议。拥有合法 peer 证书和共享 Secret 的成员属于受信任参与者，Raft 无法防御被攻陷的成员伪造共识流量。共识数据库中包含管理员 Token 和配置密钥事实，应采用卷加密、最小权限和独立备份权限；本地 Token 缓存加密并不等于 Raft 数据库已加密。

　　核心命令上限为 1 MiB，包含 JSON 与 base64 序列化开销，而不只计算原始 YAML 字节数。因此一个接近本地 Runtime YAML 上限的文档仍可能超过集群命令预算并被拒绝；大配置应先评估实际编码大小，不能将本地文件上限直接当作可共识载荷上限。

## 9. 云原生部署必须遵守的契约

　　参考配置为 `config/server_raft.example.yaml`，它能被当前配置解析器解析，但 DNS、业务后端、证书与环境变量均需要实际部署替换，不是已验证的完整部署包。三个节点保持同一 group_id/初始 peer 集合，使用各自不同的 numeric ID、node_id 和独立 data_dir/PVC；不能共享可写 Bolt/WAL 目录。

　　StatefulSet 应使用 Parallel 创建，Headless Service 的 peer 发现应开启 publishNotReadyAddresses，避免 Ready 依赖 quorum、quorum 又依赖 Ready 后才出现的 DNS。peer 端口在内部网络开放；客户端数据服务与管理员入口单独控制访问。PDB 建议限制一次至多主动中断一个 voter；结合跨宿主反亲和性，单机测试不等于具备跨机器故障域。

　　`listen` 是本地绑定地址，可为 0.0.0.0；`peers[id]` 是 advertised DNS，二者不需要相同。`health_listen` 是可选独立 HTTP probe 端口，仅接受 GET /health/live 与 /health/ready，不能代理 /raft 或管理员接口。live 不依赖多数，ready 依赖多数和物化。peer mTLS 端口不能直接当作无需证书的 Kubernetes HTTP probe。

　　初次使用需提供 THRESHOLD_RAFT_SECRET，动态认证还需共同的 THRESHOLD_MASTER_SECRET。这两者是不同用途的 Secret，不应复用。peer TLS、Listener TLS 和管理员 gRPC 的证书配置仍需分别正确部署；peer Secret 不替代管理员认证。管理员首次初始化在当前 Leader 进行，读取该副本生成的一次性 passcode；登录所得 Token 同步后可在其他正常副本验证，但写入仍应发送给 Leader。

　　普通 quorum 丢失只降 Ready，不应触发 live 失败或自动重建库。终止性 storage/transport loop 失败会触发 Server 退出清理。SIGTERM 停止 Listener 并关闭会话，gRPC drain 等待最多五秒后异步发起强制 Stop，不重新等待不响应取消的 handler。当前库的 Stop 也可能被 GracefulStop 的内部锁阻塞，因此不能在退出调用方同步等待它。这不保证所有业务 goroutine 在五秒内结束，也不是全进程硬实时退出保证；文件系统卡死或外部插件自身异常仍需平台 terminationGracePeriodSeconds 的兜底。

## 10. Review 路径

　　建议先看控制面事实，再看共识内核，最后看故障测试，避免一上来陷入完整网络实现。

| 顺序 | 文件/方法 | 需要核对的判断 |
| --- | --- | --- |
| 1 | `pkg/config/config.go`、`cmd/server/cluster.go`、`cmd/server/main.go` | opt-in、稳定身份、join 与 bootstrap、TLS、资源关闭顺序 |
| 2 | `server/grpc/handler.go`、`cluster_control.go`、`device_auth.go` | Token 准入、准备随机事实、禁用本地文件 reload、哪些 RPC 已接入 |
| 3 | `server/node/controlplane.go` | 统一 Node commit 入口，不让 RPC 越过它直接改内存 |
| 4 | `server/controlplane/runtime_config.go`、`runtime_consensus.go`、`cluster.go` | commit 在 publication 前、后台物化与 serving applied index |
| 5 | `server/fingerprint/committed.go`、`server/admin/committed.go`、`server/token/committed.go` | 复制事实而非副本随机运算；本地缓存不是权威 |
| 6 | `server/consensus/command.go`、`group.go:readyLocked/ChangeMember` | CAS、dedup、持久化前不能发消息、单项 ConfChange、失败停止 |
| 7 | `server/consensus/disk.go`、`membership.go` | applied 与状态原子、suffix recovery、成员地址、磁盘压缩 |
| 8 | `server/consensus/host.go` | peer 验证、有界通信、barrier、动态寻址、live/ready 分离 |
| 9 | `cmd/server/cluster_e2e_test.go`、`server/consensus/*_test.go` | 真实后台效果，不只比较三份 JSON |

　　进一步安全审计重点保留为：开放会话撤权、配置 publication 与授权的并发线性化点、插件故障恢复控制面、画像告警复制、Token/证书轮换、跨机故障和灾备。不要因为 Raft 内核通过故障测试，就推导出这些上层安全特性已经自动成立。

## 11. 测试记录入口

### 11.1 当前控制面接口清单

| RPC | 集群中的行为 |
| --- | --- |
| InitAdmin、LoginAdmin | Leader 提交账户哈希或登录 Token；Follower 写入不透明转发 |
| RegisterDevice、UnregisterDevice | Leader 提交设备事实或 tombstone |
| ListDevices | quorum/materialization gate 后读取本地已发布树 |
| GetApp、ListApps | gate 后返回配置及文档版本 |
| UpsertApp、DeleteApp | Leader CAS 修改完整 Runtime 文档，保留原有安全策略 |
| ReloadSecurityRuntime | 版本化 security_runtime 文档进入共识；不允许关闭固定 SR |
| GetSecurityRuntimeStatus | 返回当前本地 Runtime publication 与插件元数据 |
| IssueCrossAppToken | 根据共同的已提交策略签发无状态 HMAC Token，不逐条入日志 |
| SetDeviceAuthMode、GetDeviceAuthMode、ListDeviceAuthModes | 认证模式元数据管理，不承诺逐设备握手强制策略 |
| ClusterControl.GetStatus | 节点/Leader/Term/commit/applied 发现信息，不是 quorum 健康证明 |
| ClusterControl.ChangeMember | 管理员授权后的 add-learner/promote/remove，公开幂等 RequestID |
| ReloadServerConfig | 集群模式明确禁用本地文件/模块 reload，避免绕过共同策略 |

### 11.2 复跑入口

　　新增严格/宽松业务准入模式的完整语义、配置和 review 路径见《集群安全模式-严格与宽松》。默认 strict 保持既有 quorum/publication 准入；relaxed 只放宽业务策略新鲜度，管理与 ready 不放宽。模式属于 `security_runtime.cluster_security.mode`，通过普通 Runtime 配置 CAS 共识变更，不走 ConfChange。宽松转严格不能承诺失联副本当场生效；必须追赶或隔离旧副本。真实三节点模式切换、分区撤权及两种数据面测试已纳入统一脚本。

　　云原生前收尾用例为 `TestFiveServerProcessesExpansionFailoverConfig`：公开控制面动态 3→4→5→4→3、Learner 期间 Leader 崩溃、App 后端在线切换、新 voter 重启、五节点 majority 边界与全组重启恢复；每个扩容节点都有真实后台请求验证。`scripts/test_consensus.ps1` 已同时纳入原三节点与新五节点用例。扩容中暴露的旧 snapshot ConfState 不含新 Learner 问题已修正：每次应用成员变更后刷新 checkpoint，使需要快照的新节点能够追赶。该行为的 review 入口为 `server/consensus/group.go:readyLocked/snapshotLocked` 及 `TestNewLearnerAfterCheckpointGetsCurrentMembershipSnapshot`。

　　2026-10-03 收尾执行通过：内核和 Node 五轮 race、三节点及五节点真实进程各五轮 race（Server 包合计 382.729 秒）、全仓库常规回归、全仓库 race 与 go vet。此前扩容失败及修复、精确验证范围和未验证边界均记录在故障报告第 5、6 节，不将本机证据扩大为 Kubernetes 或跨机生产认证。

　　本轮的执行结果、失败修正与限制记录在《共识改造-Step2-故障测试报告》。可重跑 `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test_consensus.ps1 -Repeat 5 -Full`。该脚本包含内核/Node race、真实 Server 多进程故障与业务验证、全仓库 Go 回归和 go vet。
