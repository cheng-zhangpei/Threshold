# Threshold Portrait 画像引擎单机测试报告

作者：程章培  
组织：第十一研究室 · 算力基础设施安全组  
测试日期：2026-10-02  
配套设计：[画像引擎单机设计说明](Portrait画像引擎单机设计说明.md)

## 1. 验证目标和环境

本次验证目标是初步生产所需的单机异步画像闭环：正常请求继续执行，后台依据历史和窗口产生 Finding，之后合法请求也按已发布隔离姿态阻断；管理员能够查询、解除，解除及重启不能造成版本倒退或显式黑名单绕过。测试同时验证算法分支、资源预算、持久化失败和并发关闭。

环境为 Windows、本机 Go 1.25.10、临时 BoltDB、回环 gRPC/HTTP/TLS Listener。所有攻击与正常行为样本由测试确定性构造，不是真实流量标注数据集。没有多节点、跨机网络、Raft 故障或 K8S Operator 的验收结论。

新增测试主要位于 `server/decision/v2/production_test.go`、`server/decision/async_production_test.go`、`server/portrait/production_test.go`、`server/grpc/portrait_control_e2e_test.go`、`server/tcp_listener/portrait_stream_test.go` 及 `pkg/config/config_test.go`。原有硬规则、Mode3 Legacy、动态密钥、mTLS、客户端代理和统一 Sender 测试继续参与回归。

## 2. 算法触发与正常对照

| 验证项 | 异常或边界输入 | 正常对照 / 检查点 | 结果与证据 |
| --- | --- | --- | --- |
| 非工作时间 | 长连接最新操作发生在凌晨 | 白天操作零分；按操作时间，不按旧建连时间 | 通过，`TestProductionFactorTriggers/off_hours_and_latest_event` |
| 写比例漂移 | 基线写比例 0.1，当前全部为写 | GET 为零分且仍具 Available | 通过，`write_ratio_drift_and_normal` |
| 删除因子 | 三次 DELETE | GET `/delete`、GET `/image.delete` 不计删除；空操作不 panic | 通过，`delete_method_not_path_substring` |
| 登录失败因子 | 三次及五次可信失败 | POST `/login_failed` 不算结果；成功事件重置；单次失败不升级 | 通过，`trusted_login_results_and_reset` 和补充分支测试 |
| 频率异常 | 恒定五次事件基线，当前超过一百条 | 小窗口不因低于基线被判为攻击；零方差仍能检测增长 | 通过，`frequency_constant_baseline_and_normal` |
| 设备信任 | 有历史用户出现未知设备 | 已知设备零分；新用户和低历史另有保守分支 | 通过，`unknown_and_known_device` |
| 历史违规 | 80% 告警连接；30% 中等比例 | 无告警历史为零分并保留覆盖度 | 通过，`history_violations_and_clean_history` 和补充分支测试 |
| 黑名单硬规则 | 管理员显式拉黑设备 | L0 GET 同样在 Runtime 前拒绝 | 通过，既有 `TestFilter_BlacklistedDevice` 与 gRPC 黑名单测试 |
| 删除硬规则 | 窗口达到阈值 | 阈值零可关闭；阈值 20 时十次合法删除不隔离 | 通过，硬规则及合法批量场景 |
| 登录硬规则 | 五次失败 | 成功结果重置，不再触发暴力尝试规则 | 通过，既有硬规则与补充重置测试 |
| 重复违规硬规则 | 相同设备最近三条均带告警 | 解除前的历史不再立即重新封禁；历史仍保留 | 通过，既有硬规则与 `TestProductionClearFencesHistoricalRepeatOffender` |
| 动作边界 | 0.3 / 0.6 / 0.8 及边界前一档 | 精确区分 ALLOW、AUDIT、ALERT、BLOCK | 通过，`TestProductionDecisionBoundaries` |
| 静态等级 | 相同 0.55 分输入 L2 和 L3 | L2 达到 ALERT，L3 达到 BLOCK | 通过，动作边界测试 |
| 代价分支 | 提高误拦代价 | BLOCK 分支降为 ALERT；ALERT 仍按现有语义隔离 | 通过，补充策略边界测试 |
| 置信度 | 零覆盖、零样本、五十样本、单调序列 | 无覆盖为零，充分数据可达 1，没有 NaN | 通过，配置/置信度测试 |
| 短历史窗口软告警 | 最近十条历史、五十可信样本、组合异常 | `V2_ENGINE` 产生 ALERT，没有命中删除等硬规则 | 通过，`TestProductionSoftAlertReachableWithShortHistory` |
| 因子关闭 | 关闭全部软因子 | 风险和置信度为零；关闭因子不计覆盖率 | 通过，补充分支测试 |
| 基线污染 | 带告警的完成连接 | 不学习成正常；解除后再关闭也保留历史标记 | 通过，学习排除与解除标记测试 |

以上覆盖当前已实现的规则和因子触发。登录结果场景是可信事件的算法测试，不能表述为已接入生产后端登录响应。DELETE 的证据是请求尝试，不代表后端成功删除了对象。

## 3. 异步执行、隔离与故障矩阵

| 场景 | 验证内容 | 结果与主要测试 |
| --- | --- | --- |
| 评分耗时 | 人为挂起 Evaluator，ObserveOperation 不等待评分；完成后才更新姿态 | 通过，`TestAsyncAnalyzerDoesNotDelayCurrentOperationAndBlocksFuture` |
| 拆连接规避 | 相同用户、设备、Target 的三个连接各发送一次 DELETE | 通过，`TestProductionCrossConnectionWindowIsolation` |
| 主体隔离 | 不同设备或 Target 不累加同一删除窗口 | 通过，同上 |
| 时间窗口到期 | 到期旧事件不与新事件一起达到删除阈值 | 通过，`TestProductionWindowExpiryAndLegalBatchPolicy` |
| 版本冲突 | 使用旧 Generation 解除 | 拒绝，不改变姿态 |
| 排队旧证据 | Evaluator 挂起期间解除，然后释放旧评分 | 通过，旧 Finding 不重新隔离 |
| 历史旧证据 | 解除后提交正常新请求，原来三条告警历史仍存在 | 通过，不立即重复封禁 |
| 重启恢复 | 停止 Analyzer，使用同一数据库新建引擎 | 通过，未到期阻断恢复 |
| TTL | 到期后读取执行姿态 | 通过，解除异步阻断；不删除显式黑名单 |
| 队列溢出 | 暂停 Worker、填满队列、继续提交 | 通过，`PORTRAIT_QUEUE_OVERFLOW` |
| 活动窗口预算 | MaxSubjects 为 1，第二个不同主体进入 | 通过，`PORTRAIT_SUBJECT_LIMIT` |
| 单窗口预算 | MaxWindowEvents 为 1，再提交一个事件 | 通过，`PORTRAIT_WINDOW_LIMIT` |
| 证据大小 | 操作元数据超过 4096 字节 | 通过，`PORTRAIT_EVIDENCE_LIMIT` |
| nil 评估结果 | Evaluator 返回 nil | 通过，`PORTRAIT_NIL` |
| 未知动作 | Evaluator 返回负值动作 | 通过，`PORTRAIT_INVALID_ACTION`，不 panic/放行 |
| 评估 panic | Evaluator panic | 通过，`PORTRAIT_EVALUATOR_PANIC`，Worker 异常被捕获 |
| 历史读取失败 | 注入 View 错误 | 通过，`PORTRAIT_HISTORY_READ_FAILED` |
| 姿态写失败 | 注入 Update 错误 | 通过，内存仍阻断、Failures 增加 |
| 解除写失败 | 隔离后注入数据库故障，再解除 | 通过，解除失败并恢复原阻断 |
| 关闭写失败 | 摘要写入遇到数据库故障 | 通过，发布 `PORTRAIT_PERSIST_FAILED` |
| 恢复数据损坏 | 非 JSON 或缺失主体/版本的姿态 | 通过，拒绝初始化，不按空画像启动 |
| 动作执行 | ALLOW/AUDIT 与 ALERT/隔离/阻断/限流动作 | 通过，前者不隔离，后者改变后续姿态 |
| 敏感字段 | 请求含 Body 和 Cookie/Header | 通过，画像告警不保留这些字段 |
| 停止与并发投递 | Stop 后及并发生产者提交 | 通过，无 closed channel panic；race 检查通过 |
| 并发摘要 | 相同连接时间的不同连接关闭 | 通过，两份摘要及聚合不丢失 |
| 长连接 | 5000 次交替 GET/PUT 和不同路径 | 通过，详细事件 4096、计数键不超过 258，总数 5000、写比例 0.5 |
| 重复关闭 | 同一摘要二次提交 | 通过，累计连接数仍为 1，写操作仍为 2500 |
| 关闭时间 | 关闭证据后台处理延迟 | 通过，摘要使用关闭时刻，不加入后台排队时间 |
| 配置非法 | 零预算、负 TTL、历史超范围、未知/重复因子、负权重、NaN、无序阈值 | 通过，启动解析拒绝 |
| 配置透传 | YAML 设置删除阈值 20、因子权重 0.8 | 通过，解析结果匹配配置 |

队列/存储故障下的当前请求仍可能已经按之前姿态被接纳，故障姿态作用于后续请求。磁盘写失败时不能承诺该次隔离在进程崩溃后恢复；失败解除则绝不会报告为成功。

## 4. 真实后端链路证据

### 4.1 Mode2/gRPC 业务与管理员接口

`TestPortraitControlChangesRealBackendAdmission` 启动真实 gRPC 服务、真实 Security Runtime HTTP Adapter、统一 Sender 和本机 HTTP 后端。为聚焦画像与管理员控制，会话认证上下文在测试中预置；完整动态密钥/证书准入由原有认证测试承担。

| 阶段 | 客户端行为 | 返回 | HTTP 后端累计调用数 |
| --- | --- | --- | ---: |
| 姿态正常 | 三次 DELETE | 三次 OK，响应包含真实后端内容 | 3 |
| 等待后台 Finding 生效 | 查询设备隔离 | 规则为 `HARD_BULK_DELETE`、动作为 `BLOCK_DEVICE` | 3 |
| 姿态已隔离 | 正常 GET | BLOCKED | 3 |
| 旧版本解除 | 管理 RPC 使用错误 Generation | FailedPrecondition | 3 |
| 正确版本解除 | 管理 RPC 使用查询出的 Generation | 成功 | 3 |
| 已解除 | 正常 GET | OK | 4 |
| 显式黑名单 | 设备拉黑后再次 GET | BLOCKED | 4 |

没有管理员 Token、无效 Token 的查询和解除返回 Unauthenticated；非法 Scope 返回 InvalidArgument。测试通过生成的 gRPC Client/Server 做实际序列化和网络调用，并检查实时组件及后端调用数，不只检查返回消息。adminctl 新命令编译通过并复用相同 Client；本轮未做独立 adminctl 进程的证书部署演练。

### 4.2 Mode3 Legacy 与 Stream V1

原有 `TestMode3LegacyPortraitV2AsyncFindingBlocksNextFrame` 使用真实 TLS Listener 完成 Legacy 握手。同一 TLS 会话三条 DELETE 正常完成，后台 Finding 生效后下一条 GET 得到 StatusBlocked。其 Runtime 是计数替身，因此不将该测试单独称为真实后端 HTTP 全链路；真实后端证据由上一节提供。

新增 `TestPortraitPostureRejectsNewV3BeforeBackendDial` 先产生设备隔离，再通过真实 TLS Listener 提交有效动态密钥 v3 握手，返回 StatusBlocked，真实 TCP 后端接受连接数保持零。原有 v3 动态密钥端到端测试继续验证主动推送、双向分块、半关闭和 EOF，没有被画像接入破坏。现有 OPEN 透明流被新告警强制终止不属于当前实现和测试声明。

## 5. 回归和覆盖率

已执行画像相关包测试、Go race detector、全仓 `go test -buildvcs=false ./...` 和全仓 `go vet -buildvcs=false ./...`。最终命令退出成功，没有竞态报告。覆盖率文件位于 `.cache/portrait-coverage.out`，通过 `go tool cover -func` 查看。

本轮复验脚本的包内语句覆盖率如下。这些数字仅用于定位测试空白，不能解释为攻击检测率。

| 包 | 语句覆盖率 |
| --- | ---: |
| `server/decision`（含异步 Analyzer 与兼容规则） | 86.2% |
| `server/decision/v2` | 96.3% |
| `server/portrait` | 51.9% |
| `server/grpc` | 38.2% |
| `server/tcp_listener` | 66.4% |
| `pkg/config` | 52.5% |
| `cmd/adminctl` | 22.4% |
| `cmd/server` | 0.0% |

覆盖率是语句执行比例，不是检测准确率。各包默认仅统计本包测试执行的语句，跨包集成测试对依赖的调用不会自动增加依赖包覆盖率。因此不能看到 Portrait Store 的某个函数本包覆盖为零，就推断跨包故障/恢复测试没有执行它；反过来也不能用高覆盖率替代实际业务验收。

本轮核心算法已有七因子、硬规则、完整阈值动作与异常基线的直接断言。其余广泛包还包含与画像无关的管理员命令、旧路由、业务适配器和主程序启动路径，不能表述为整个项目已经穷尽所有分支。特别是 `cmd/server` 的包内语句覆盖较低，编译及配置验证不等价于主程序所有启动组合的系统验收。

## 6. 复现方式

项目根目录执行：

```powershell
./scripts/test_portrait.ps1 -Full
```

脚本把 Go 编译缓存放在项目 `.cache/go-build`，执行相关包的 race/coverage 测试，`-Full` 追加全仓回归，随后执行全仓 vet。任一步失败会返回错误。测试使用临时数据库和本机端口，不需要预置生产数据库、管理员 Token 或真实后端部署。

单独核查主链路：

```powershell
go test -buildvcs=false ./server/grpc -run TestPortraitControlChangesRealBackendAdmission -v
go test -buildvcs=false ./server/tcp_listener -run 'TestMode3LegacyPortraitV2AsyncFindingBlocksNextFrame|TestPortraitPostureRejectsNewV3BeforeBackendDial' -v
```

## 7. 验收结论与未验证内容

当前单机版本完成了有界异步观察、跨连接风险积累、可达的软评分、正常与异常对照、姿态持久化/TTL/版本解除，以及真实后端访问变化的验证，可作为受控环境初步生产验证的基础。默认三次 DELETE 策略必须结合业务调整，不承诺对合法管理行为零误报。

没有真实标注攻击数据集、长时间高负载试验、每类协议的 L7 信号、可信后端登录结果入口、完整操作结果画像、已有 Stream V1 会话定向撤销、多节点一致性、Raft 分区/恢复和 Operator 验收。因此没有给出检测准确率、召回率、误报率、吞吐量或多节点生产 SLA。后续分布式工作应优先明确隔离姿态和管理员 override 的复制与到期语义。
