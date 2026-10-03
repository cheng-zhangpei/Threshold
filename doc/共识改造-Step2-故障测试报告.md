# 共识改造 Step 2：故障测试报告

作者：程章培  
组织：第十一研究室 · 算力基础设施安全组  
日期：2026-10-03

## 1. 目的与环境

　　验证的是单个 Raft Group 的实际控制面与网关行为，不只检查三份状态结构相同。本机 Windows、Go 1.25.10、etcd/raft v3.6.0；所有副本使用独立临时目录、Bolt 数据库和网络端口。环境是真实多进程 loopback，不是三个宿主机或 Kubernetes 集群。测试不测吞吐量、不生成伪造的跨机延迟数据。

　　内核故障测试使用真实 Raft 库和独立磁盘，但采用可控进程内消息投递。生产 transport 测试使用真实 socket 与受验证 peer mTLS；Server 端到端使用三个真实 main 子进程、真实 adminctl、真实 gRPC、TLS v3 和 HTTP 后端，另加入第四个进程验证成员管理。Server 故障注入只切断 peer/barrier 网络，客户端端口仍可达，所以“拒绝旧策略”不能用客户端连接不上掩盖。

## 2. 测试矩阵

| 场景 | 验证对象 | 判断标准 |
| --- | --- | --- |
| 多数提交、重复提交、版本冲突、删除 | 内核确定性状态机 | 相同 RequestID 返回原回执；变更事实复用 ID 被拒绝；tombstone 不被旧创建复活 |
| 32 个并发 CAS | 内核 | 同一资源版本只有一个成功者 |
| 12 个并发 App RPC | 真实 Leader、Runtime、gRPC | 相同完整文档版本只有一个成功者；副本读取共同的新版本 |
| 隔离旧 Leader、多数重新选举 | 内核与真实 Server | 少数不能承认写入；旧策略不能通过准入；后端效果计数不增加 |
| 在多数侧撤销设备，再恢复网络 | 真实三节点 | 健康多数拒绝设备；旧 Leader 追赶后同样拒绝 |
| 只剩一个 voter 可达 | 真实 Server | 新业务准入与管理员撤销都不能成功；live 保持成功，ready 失败 |
| 现任 Leader 被直接杀掉 | 真实 Server | 其他两个 voter 选主，仍可验证原 Token 和策略，继续提交设备注册 |
| 单副本与全部原始副本重启 | 真实 Server | 不重建数据库仍恢复管理员、Token、设备、配置版本和真实后端路由 |
| 落后 Follower 越过压缩点 | 内核、真实 peer TLS transport | 使用 checkpoint 恢复并追上完整资源版本 |
| 磁盘 applied prefix 压缩 | 内核 | 删除已应用旧日志，不删除未应用 suffix；状态和旧回执重启后仍可读 |
| durable 但尚未 apply 的 suffix | 内核 | 重启回放成功，资源、回执和 applied 连续 |
| 直接进程退出 | 内核子进程 | 跳过 Close/defer 后，已承认写入仍恢复 |
| 存储失败、坏 applied/ConfState/commit | 内核 | 副本失败停止或拒绝启动，不继续发消息或声称正常 |
| 新 learner、promote、restart、remove | 真实四进程及 adminctl | 新进程得到共同凭据和 Version；移除后不 Ready；旧 ID 不可再次使用 |
| 移除正在运行的 Leader | 内核与真实 Server | 已移除 Leader 立即退位，剩余两个 voter 选主并继续访问后端 |
| 动态 3→4→5→4→3 | 真实五进程及 adminctl | 逐个 add-learner/promote/remove；新增节点实际请求使用共同 App 后端 |
| Learner 加入期间 Leader 崩溃 | 真实五进程 | 原 voter 重新选主；新 Leader 修改 App；Learner 与恢复节点获取同一版本 |
| 五节点失去两个/三个进程 | 真实五进程 | 三个存活节点仍提交新配置并访问后端；两个存活节点拒绝配置和业务且没有后端效果 |
| 五 voter 全组重启 | 独立数据库与原始 YAML | 从磁盘恢复扩容成员状态；所有节点配置版本、后台效果一致，之后继续修改配置 |
| 老快照之后新增 Learner | 内核专项回归 | 成员变更立即刷新快照 ConfState；新 Learner 实际经快照追赶成功 |
| 生产 peer 身份验证 | 真实 TLS socket | 验证 server/client 证书；缺客户端证书、错误 Secret/group 被拒绝 |
| 非法来源/目标/消息类型 | peer transport | 未知 From、错误 To、MsgProp/Hup/Beat 不进入业务提交路径 |
| 有界并发 body | peer transport | 预算耗尽时返回 503，不无限接收大消息 |
| unsafe 配置 | Config/Host | 非 loopback 明文、半 TLS、弱 TLS、跳过证书校验、不合法超时被拒绝 |
| 本地物化慢/锁被占用 | Cluster gate | 请求遵守 deadline，不在 admission 中无限等待 Reload 锁 |
| 长期 gRPC stream | graceful shutdown | 合作取消或忽略取消的 handler 均不能令 drain 无限等待；预算后强制 Stop |
| Mode2 HTTP 后端切换 | 真实 gRPC 与 HTTP Adapter | 三个节点由 BACKEND_A 切换到 BACKEND_B，不只改变数据库 |
| Mode3 TLS v3/Stream V1 | 真实 Listener 与 TCP 后端 | 三副本新连接可达配置 Backend；撤销设备后三副本均拒绝新连接 |
| 单机兼容回归 | 全仓库 Go 测试 | 默认 Raft 关闭；原客户端、Runtime、画像、连接池等现有测试通过 |

## 3. 关键执行记录

　　真实多进程端到端 fault/race 测试连续五轮通过，命令如下。每轮包含多数/少数分区、设备撤销、现任 Leader 崩溃、全组三副本重启，以及第四个新进程的 learner/promotion/removal，最终检查实际 Backend 响应和控制面版本。

```powershell
$env:GOCACHE='A:\personal_project\Threshold\.cache\go-build'
go test -buildvcs=false -race ./cmd/server -run '^TestThreeServerProcessesRealPolicyConsensus$' -count=5 -timeout 300s
```

　　修正 Leader 移除后不退位的问题、加入真实移除现任 Leader 的回归后，最终 `scripts/test_consensus.ps1 -Repeat 5 -Full` 整套执行通过：其中多进程 fault/race 五轮耗时 148.493 秒，内核五轮 27.158 秒、coverage 73.3%，Node 五轮 6.013 秒、coverage 65.0%；随后全仓库常规回归和 go vet 均通过。

　　上述时间是测试运行时间，不是请求吞吐量或服务延迟。之前的一轮五次真实端到端 race 执行耗时 135.373 秒；更早三次耗时 55.788 秒，但当时尚未包含最终 Leader 移除用例且使用更短选举时序，不能拿这些时间作性能对比。

　　收尾将 barrier 获取索引改为读取 BasicStatus，避免每次准入复制整份设备与凭据快照；该变更后真实多进程 race 又连续五轮通过，耗时 155.277 秒，peer transport 五轮通过。gRPC drain 另补充忽略 context 取消的 handler 用例，验证强制 Stop 后不会重新等待 GracefulStop 的后台 goroutine。

　　gRPC 停机修正后，两类 handler 的 drain 回归连续十五轮通过，耗时 3.754 秒；测试使用 50ms 缩短预算，生产预算仍为五秒。此时间同样不是网关性能数据。

　　内核、Node 和 gRPC 包的五轮 race/coverage 测试通过：consensus 22.279 秒、Node 3.159 秒、gRPC 5.759 秒。包内 statement coverage 分别为 73.0%、65.0%、31.7%；端到端子进程的跨包行为不会因此自动计入这些数字，不能把它们宣传成全系统覆盖率。Cluster gate 的慢物化锁 deadline 测试另重复五次通过。

```powershell
go test -buildvcs=false -race ./server/grpc ./server/consensus ./server/node -count=5 -timeout 180s -coverprofile .cache/consensus-integration-coverage.out
go test -buildvcs=false -race ./server/controlplane -run '^TestClusterGate' -count=5
go test -buildvcs=false -race -p 2 ./... -timeout 300s
go vet -buildvcs=false ./...
```

　　全仓库常规 Go 回归通过；全仓库 race 以包并行度 2 完成通过；go vet 通过。统一复跑入口为 `scripts/test_consensus.ps1 -Repeat 5 -Full`，其中包括真正的 Server 多进程测试，不是只跑内核 harness。

## 4. 测试过程中发现并修正的问题

　　早期真实 Mode3 探针使用已经不属于 App Backends 的旧 Target，Sender 正确拒绝，说明测试期待与受控拨号策略不一致。探针改为声明的 Backend，并保留目标访问限制，未为了测试放宽网关行为。

　　全仓库高并行 race 运行曾出现管理员初始化被当前节点拒绝：测试在编译 adminctl 前缓存了 Leader ID，编译期间发生选举，随后仍向旧 Leader 发起初始化。修正为编译之后重新发现并通过 ready 检查当前 Leader，同时将真实进程 fixture 的 tick 调整为 100ms。最终多轮与完整 race 复跑通过。本次失败未被忽略或记成“全部首次通过”；它也不能被说成网关错误承认了少数写入，实际行为是正确拒绝。

　　补齐新成员地址的 committed metadata 后，真实新增实例不再依赖手工逐个编辑现有节点 YAML。移除节点的 barrier 也校验当前 committed membership，防止已被移除、但本地尚未收到最后变更的实例继续取得准入证明。

　　进一步补测移除现任 Leader 时，发现库默认未开启 StepDownOnRemoval，被移除 Leader 可能继续发心跳，令剩余 voter 无法重新选举。这是真实集成缺口，不是测试期待错误。现已显式开启该选项，并增加内核与真实进程成员管理回归。

　　停机补测中的忽略取消 handler 曾触发测试超时。排查当前 gRPC 库发现：GracefulStop 在等待 handler 时可能持内部锁，强制 Stop 也可能等待该锁；因此只删去外层等待 done 不足以保证退出调用方返回。修正为预算到期后异步发起 Stop，不同步等待两个库内停机调用，并针对合作取消/忽略取消两类 handler 重复测试。这个保证限定为退出调用方不无限等待，不宣称 Go 可以强行销毁仍不配合的业务 goroutine。

## 5. 云原生前动态扩缩容收尾验证

　　云原生前最后一组新增 `TestFiveServerProcessesExpansionFailoverConfig`，复用原三节点真实进程夹具与故障前置流程，之后通过公开 API 动态扩容至五节点。第四、第五节点均在作为 Learner 时经历当前 Leader 被直接终止，继任 Leader 执行带 ExpectedVersion 的 App 后端变更；恢复旧 Leader、提升新 voter 并重启它后，验证每个成员的共同配置版本、真实 Mode2 HTTP 后端响应。五 voter 失去两个进程后提交新的 App 配置并访问真实后端；再失去一个进程后，存活进程 live 成功、ready 失败，配置修改与业务准入均不成功，后端计数不增长。恢复与全组重启后验证先前确认的版本不丢失、被拒绝修改未污染状态，再执行新配置写入、所有五节点 TLS v3 探针，最后逐步移除第五、第四节点并在剩余三节点继续更新和执行配置。

　　这次扩容测试前两次失败在第五节点等待 Ready。日志证明它不断拒绝 Leader 的旧快照：快照 ConfState 未包含新节点自身。原因是重启后的 checkpoint 已压缩早期日志，而后续成员变更尚未达到普通快照周期；新 Learner 无法用这份旧快照启动。这不是通过延长等待修正的测试抖动。修正 `Group.readyLocked/snapshotLocked`，在成员变更已持久化、应用并 Advance 后立即创建包含当前 ConfState 和同一 applied 状态的快照。专项 `TestNewLearnerAfterCheckpointGetsCurrentMembershipSnapshot` 在较大快照周期下确认新成员立即出现在快照中，且新 Learner 确实经快照获得完整设备版本。

　　最终脚本 `scripts/test_consensus.ps1 -Repeat 5 -Full` 中，内核五轮 race 通过，耗时 29.681 秒、statement coverage 73.3%；Node 五轮通过，耗时 3.089 秒、coverage 65.0%；原三节点与新增五节点真实进程用例各连续五轮通过，Server 包合计耗时 382.729 秒。五节点 quorum 故障采用进程终止，三节点网络分区仍由前置用例覆盖；不将这些结果描述为五节点跨宿主机网络分区实测。五节点动态配置验证集中在 App 路由及共同管理员/设备状态，不能推导所有 Runtime 字段和外部插件配置均完成相同强度的五节点验证。

　　最终全仓库 race 命令 `go test -buildvcs=false -race -p 2 ./... -timeout 360s` 执行通过，其中 Server 包耗时 79.575 秒（包含三节点和五节点真实进程用例）。这是测试执行时间，不是容量或时延指标。

　　上述五轮脚本最终以退出码 0 完成：后续全仓库常规回归通过（Server 包 86.844 秒），`go vet -buildvcs=false ./...` 通过。复跑入口已将三节点、五节点用例都纳入固定表达式，真实进程五轮预算调整为 600 秒。结论为可以开始云原生接入开发，仍保留下节列出的生产与安全边界。

## 6. 尚未验证与保留边界

　　没有宣称完成实际 Kubernetes 部署、跨宿主机分区、长时间 soak、真实断电、坏盘/慢盘故障注入、Secret/证书轮换、大规模设备状态、分块快照、永久 majority 丢失恢复或备份演练。现有整块快照上限与无自动过期回执限制了适用规模，必须在扩规模前明确容量策略。

　　没有重新运行 Linux LD_PRELOAD 的 `e2e_mode3_stream_v1.sh`；本轮 Windows 环境的 WSL 查询失败。Mode3 证据来自真实 TLS v3 wire probe、Listener/StreamSession Go 测试和全仓库客户端 Go 回归，不等同于重新验证全部 Linux Hook 语义。客户端 C Hook 本轮没有修改。

　　插件不可用时的全组坏配置自救、存量 Stream 连接立即撤权、画像历史是否共识、授权线性化点、Token/证书轮换与时钟偏差仍需后续安全设计。测试证据支持“开始云原生接入开发”的结论，不支持“所有生产安全与灾备要求都已完成”的结论。

## 7. 严格/宽松业务准入模式补测

　　增加 `security_runtime.cluster_security.mode`，默认 strict，显式 relaxed 仅放宽业务准入的新鲜度；管理、写入、成员操作及 ready 仍保持 quorum/完整发布屏障。具体语义、配置提交方法与 review 路径见《集群安全模式-严格与宽松》。现有第 2 至第 5 节的少数派拒绝业务结论适用于默认 strict，不作为 relaxed 的承诺。

　　配置和控制面单测各五轮 race 通过：`pkg/config` 2.590 秒，`server/controlplane` 3.742 秒。涵盖默认值与拼写错误拒绝、动态无效值不递增版本、持久化恢复、App 更新保留模式、未初始化/物化失败/零索引/取消/停止拒绝，以及 relaxed 的 Admit 成功不能让管理 Sync 跳过 quorum。

　　真实三节点 `TestThreeServerProcessesStrictRelaxedSecurity` 通过实际 adminctl reload 变更共同 Runtime 文档，执行 strict→relaxed→strict、全组重启、少数派继续旧注册设备准入、多数侧撤权、少数侧管理拒绝，以及网络恢复后 Mode2 和 TLS v3 撤权生效。再次进入 strict 后隔离 Leader，两种数据面均拒绝，真实后端计数不增加。失联旧 relaxed 副本在多数提交 strict 后仍可使用旧策略，这个边界被明确验证，未宣称所有副本即时收紧。

　　最初新模式端到端五轮 race 已通过（119.352 秒），但同时运行的全仓库 race 发现测试对健康 relaxed Follower 的断言过强：撤权写入在 Leader 返回后，立即要求另一副本业务拒绝。宽松模式不提供这个即时保证。修正为先通过该副本 ListDevices 的严格管理 Sync 确认撤权已经在本地发布，再断言业务拒绝；隔离副本旧策略放行的断言仍保留。这次修正改变的是测试的语义期待，不是通过弱化严格模式或取消少数派验证来让测试通过。最终复跑结果在本节继续记录。

　　修正后的模式真实三进程 race 连续五轮通过，耗时 110.479 秒；最终 `go test -buildvcs=false -race -p 2 ./... -timeout 360s` 全仓库通过，Server 包耗时 101.044 秒，包含默认三节点、五节点动态扩缩容及新模式切换用例。后续 `go vet -buildvcs=false ./...` 通过。统一脚本已纳入模式用例并把真实进程重复测试预算增加至 900 秒；本次未再次执行完整五轮统一脚本，实际执行的是新模式五轮、配置/控制面单测五轮以及全仓库 race/vet，避免混淆不同复跑范围。
