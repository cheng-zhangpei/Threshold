# Runtime 插件化完整 Review 路径与后续演进思考

## 1. Review 的目标

　　这份 Review 不以“代码能够编译”为结束条件，而是确认外部 Runtime 已经成为一条清晰、失败闭合、可运维、可继续扩展的安全边界。Reviewer 最终需要能够回答五个问题：第三方 Runtime 必须实现什么；Threshold 仍然拥有什么；配置如何选择一个唯一的插件与操作；插件或 Reload 失败时请求是否可能绕过；未来进入多 Node、多 Region 后，哪些数据可以进入共识、哪些执行资源必须留在 Node 本地。

　　建议不要按目录逐个浏览文件，而是沿一次真实请求和一次真实配置 Reload 阅读。Review 可以分成十个小阶段，每个阶段都能独立停下、提问题和修改，不需要一次接受完整实现。

## 2. 第一阶段：先确认产品边界

　　先阅读 `doc/security_runtime_external_plugin.md` 的第一至第五章，确认当前插件化解决的是“进程外事务型安全决策”，不是通用流量劫持框架，也不是任意插件都能修改代理内部状态。Threshold 仍拥有 TLS、设备认证、Fingerprint、Node/Region 路由、App 解析、后端选择和实际副作用；外部插件只接收经过本地约束的上下文与操作，并返回允许或拒绝及事务标识。

　　本阶段重点确认当前操作级插件只接入具有完整请求边界的 HTTP Legacy Adapter。Mode3 Stream V1 是原始 TCP 字节流，只执行连接级 RoutePlan；在没有增量协议解析器前，不能把任意 Stream Chunk 发送给操作级插件。如果接受这一边界，再进入协议 Review。

## 3. 第二阶段：Review 通用 gRPC 契约

　　阅读 `pkg/proto/runtime_plugin.proto`。先看服务的六个 RPC，再看每个请求中由谁提供字段。`GetInfo` 用于协议、种类和能力握手；`Configure` 用于下发一个明确 generation 的插件专用配置；`GetStatus` 用于 Ready 复核；`Decide` 只携带可信上下文和配置映射出的操作；`Commit`、`Abort` 完成一次事务决策。

　　需要重点检查：API version 是否固定且可升级；允许结果是否强制要求 transaction ID；所有数据路径请求是否携带 expected generation；完成事务是否同时绑定 instance、generation、transaction 和 request；插件是否能够通过返回值改变 AppID、Target 或后端地址。当前答案应当是插件不能修改路由事实，只能作允许或拒绝。

　　随后阅读 `pkg/proto/runtime_plugin_smoke_test.go`，确认生成的客户端、服务端注册和基本 RPC 可实际互操作。生成文件 `pkg/proto/pb/runtime_plugin.pb.go` 与 `runtime_plugin_grpc.pb.go` 只需检查生成来源和版本，不需要逐行 Review。

## 4. 第三阶段：Review 配置和静态安全约束

　　阅读 `server/security/sidecar/pipeline.go` 和 `server/security/runtimeplugin/config.go`，再对照 `pkg/config/security.go`、`server/security/config.go` 和 `config/server.yaml`。Sidecar 是部署边界，拥有 endpoint、transport、TLS、timeout、stage 和 fail-closed；RuntimePlugin 是语义边界，拥有 kind、generation、scope 和 operations。每个运行中插件必须绑定启用的 `type: runtime_plugin`、`stage: transactional` Sidecar。建议逐条确认：全局与插件级 fail-closed 必须为 true；名称唯一；kind、generation 和 sidecar 必填；Sidecar 的 transport 只能显式选择 TLS 或 insecure；TLS 必须有 CA，客户端证书与私钥必须成对；相同 App 的作用域不得重叠；作用域 App 必须真实存在；每个插件至少声明一个操作；操作不得重复；参数只能来自路径参数、JSON body 字段或 literal。

　　特别检查受管作用域内的未知操作语义。它必须拒绝，而不是因为没有匹配操作就 bypass。只有完全位于插件作用域之外的请求才能绕过该插件，并继续经过原有 Runtime 策略。

　　配置文件内容对 Threshold 是 opaque bytes，单文件限制为 1 MiB。Review 时需要确认日志和状态接口只输出 SHA-256，不输出配置正文。生产部署必须使用 TLS 或 mTLS；配置中的 insecure 只是显式的本机开发选择，TLS 失败不能自动降级。

## 5. 第四阶段：Review 插件激活和原子 Reload

　　阅读 `server/security/runtimeplugin/manager.go` 的 `NewManager`、`activate`、`Snapshot` 和 `Close`，再阅读 `server/security/runtime.go` 的构建、Reload、交换和关闭逻辑。沿新代际创建过程检查：先完成本地配置校验；建立独立 gRPC 连接；调用 GetInfo 核对 kind、API 与事务能力；读取插件配置并计算摘要；调用 Configure；要求返回 Ready 和准确 generation；调用 GetStatus 再次复核；最后才允许整个 Runtime 代际发布。

　　实例 ID 由插件名称和 generation 组合。这个约束的目的不是美观，而是防止一次失败 Reload 复用旧实例名称、覆盖仍在服务的外部状态。Review 必须确认任何构建错误都会关闭临时 Manager，当前 Runtime 不被修改；交换成功后才释放旧 Manager；Close 可重复调用且不会遗留 gRPC 连接。

　　对应测试入口是 `server/security/runtimeplugin/manager_test.go` 和 `server/security/runtime_plugin_data_path_test.go` 中的失败 Reload 用例。Reviewer 应重点看“新 generation 不 Ready 时旧 generation 是否仍能处理请求”，而不仅是看错误有没有返回。

## 6. 第五阶段：Review 请求选择和参数绑定

　　继续阅读 `manager.go` 的 `Decide`、`resolve`、路径匹配和参数提取。一次请求必须先由 Threshold 确定 AppID，再用规范化绝对路径选择作用域，最后匹配 HTTP 方法与完整路径模板。相同请求最多只有一个权威插件。

　　参数绑定是信任边界的一部分。路径参数只能来自已经匹配的模板段；body 参数只能来自合法 JSON 对象；literal 来自受控配置。参数缺失或类型不合适必须失败闭合。外部插件不应收到未经声明的 Header、Cookie、任意环境变量或整个内部连接对象。

　　Review `manager_test.go` 中允许、拒绝、参数提取、作用域外 bypass、受管作用域未知操作拒绝和重叠作用域用例。可以额外人工构造路径清理、重复参数、非法 JSON、缺字段和方法大小写场景，确认不会产生意外匹配。

## 7. 第六阶段：Review 数据路径和副作用顺序

　　阅读 `server/security/adapter_http.go`，从本地路由和授权完成的位置开始，沿插件 Decide、Commit/Abort、后端调用和响应处理向下读。先确认插件拒绝、调用错误、超时、错误 generation、未指定决策和缺失事务 ID 均不会触达后端。

　　`before_effect` 先提交插件事务，再调用后端。它保证 Commit 失败时没有外部副作用，但不保证 Commit 成功后后端一定成功。后端失败时不能伪造回滚已经提交的状态。`after_effect` 先调用后端，失败时 Abort，成功后 Commit；它可能出现后端已成功而 Commit 失败的情况。两种模式都不是跨插件和后端的分布式事务，外部 Runtime 必须利用 request ID 和 transaction ID 实现幂等、查询和人工恢复。

　　对应测试为 `server/security/runtime_plugin_data_path_test.go`。Reviewer 应确认后端调用计数，而不只检查 HTTP 状态；只有“拒绝或提交失败时后端计数没有增加”才能证明门禁真实位于副作用之前。

## 8. 第七阶段：Review SAGE Adapter

　　阅读 `server/security/runtimeplugin/sageadapter/server.go` 和 `cmd/sage-runtime-plugin-adapter/main.go`。北向只暴露通用 RuntimePlugin，南向才了解 SAGE 的 domain、agent、tool 和 decision ID。检查 Configure 是否解析 manifest 的 domain ID 与 domain version，是否要求 LoadDomain 返回 VERIFIED，是否要求版本与 Threshold generation 完全一致。

　　检查 Decide 是否只把通用 namespace/name 映射为 agent/tool，并传递受约束的参数和 origin；SAGE decision ID 是否映射为通用 transaction ID；Commit/Abort 是否验证 instance 和 generation。当前 SAGE 以 domain ID 作为状态键，因此适配器拒绝同一 domain ID 的不同 generation 在旧实例仍服务时原地覆盖。Reviewer 需要接受或修改这一明确限制，不能把它误写成无缝热升级。

　　对应单元测试是 `server/security/runtimeplugin/sageadapter/server_test.go`，真实跨进程测试是 `server/security/runtime_plugin_sage_e2e_test.go`。后者需要真实 Python SAGE Runtime 和 Go Adapter，验证 SAGE 状态变化会影响后续决策，而且拒绝动作不会进入后端。

## 9. 第八阶段：Review 管理面、日志和故障定位

　　阅读 `pkg/proto/proxy.proto` 中的外部插件状态、`server/grpc/handler.go`、`cmd/adminctl/main.go` 和 `cmd/server/main.go`。`runtime-status` 应能展示插件名称、kind、endpoint、generation、配置摘要、提交模式、作用域和 Ready，足以判断是否加载了预期代际，但不能输出配置正文、Token、事务状态内容或完整业务载荷。

　　启动日志需要说明插件是否 Ready；Reload 日志需要区分配置校验失败、Dial 失败、GetInfo 不兼容、Configure 拒绝、GetStatus 未 Ready 和发布成功；数据路径日志需要区分 bypass、deny、Decide 错误、Commit 错误、Abort 错误和后端错误。日志字段应继续沿用项目已有的组件前缀和 key=value 格式。

## 10. 第九阶段：Review 测试证据

　　先执行插件最小门禁：`server/security/runtimeplugin` 与 SAGE Adapter 单元测试、`server/security` 中外部插件数据路径测试、`server/grpc` 状态测试、`pkg/proto` smoke test 和 `pkg/config` 配置测试。重点检查“缺少 Sidecar、类型不对、阶段不对”会在启动前拒绝。随后执行 race 检查和三个入口构建。最后再执行真实 SAGE 跨进程 E2E。

　　当前上述插件专项门禁均已通过。全仓 `go test ./...` 仍有与本功能无关的历史测试接口漂移和两个旧配置断言，因此 Review 时应把“插件专项绿色”与“全仓全部绿色”分开记录，不能互相替代。历史测试修复后，再把全仓测试提升为合并门禁。

## 11. 第十阶段：Review 文档与实现一致性

　　最后对照 `doc/security_runtime_external_plugin.md`、`doc/security_runtime_design.md`、正式设计说明书、用户手册和测试报告。重点搜索以下容易夸大的表述：插件支持所有 Stream V1 协议、外部插件可以修改路由、SAGE 同 domain ID 无缝热升级、插件与后端具有原子事务、插件失败可以 fail-open、分布式节点之间已经同步插件事务。当前实现不支持这些能力。

　　正式文档中已经为插件责任边界、代际切换和真实 E2E 留出图位。图完成后应再次检查文字引用和图中箭头：业务请求经过 Node/Runtime 后调用本地插件客户端；插件返回决策；实际后端副作用仍由 Threshold 发起；插件实例和连接不进入 Raft。

## 12. 后续插件式开发的总体判断

　　插件式架构很适合 Threshold，但前瞻性不在于“支持很多插件名称”，而在于把安全代理内部最容易快速变化的策略能力，与最需要稳定的网络、身份和路由内核分开。代理内核应尽量小而确定，负责连接安全、可信上下文、资源边界和失败语义；安全能力以版本化契约在进程外演进。这样既能接入 SAGE，也可以接入规则引擎、数据防泄漏、命令风险判断、租户自定义授权或模型推理，而无需让第三方代码直接进入代理进程。

　　这种架构还有一个重要价值：安全 Runtime 可以使用不同语言、独立发布、独立扩缩容，并拥有自己的状态和验证工具。Threshold 只需要维护通用契约、可信输入和副作用门禁。这比在代理内部不断增加 if/else 更适合长期演进，也比在代理进程内动态加载不受信任的共享库更容易隔离故障。

## 13. 哪些能力适合插件化

　　第一类是决策插件，例如 SAGE、ABAC/RBAC、风险评分、敏感操作审批和租户自定义授权。这类插件最适合当前 Decide/Commit/Abort 模型，因为它们消费可信操作并决定是否允许副作用。

　　第二类是检测插件，例如 DLP、恶意载荷检测、命令分类和审计标注。它们可能只返回检测结果而不参与事务，未来应定义独立 capability，而不是强行复用事务接口。检测插件需要明确同步阻断还是异步审计；异步插件不能反过来声称阻止了已经完成的操作。

　　第三类是协议 Adapter。HTTP、Redis、MySQL、PostgreSQL 等解析器可以模块化，但它们属于可信解析层，不应与普通决策插件拥有相同权限。协议 Adapter 负责把字节流转换为确定的操作边界，决策插件消费操作；两者必须是两级接口，避免一个外部决策插件同时解释任意 TCP 字节并控制后端。

　　第四类是遥测与审计 Sink，例如将脱敏事件发送到 SIEM、审计仓库或告警平台。这类插件应尽量异步、有界、可丢弃或降级，不应与安全阻断插件共享阻塞队列，否则审计平台故障可能拖垮数据面。

## 14. 哪些内核能力不应插件化

　　TLS 终止与证书验证、动态密钥基础校验、设备 UUID 绑定、Fingerprint 最终准入、Node/Region 路由、AppID 与 Target 的可信解析、帧长度和资源上限、后端连接所有权、Runtime 代际发布以及 fail-closed 最终裁决不应交给普通插件。这些能力组成代理的信任根，如果允许插件随意修改，插件协议本身就失去安全意义。

　　插件也不应直接持有客户端 socket、目标 socket、连接池对象、Region FSM 或 Raft 句柄。需要扩展时应传递最小不可变事实和明确操作，而不是把内部对象地址或大而全的上下文暴露出去。

## 15. 建议的演进阶段

　　第一阶段先固化当前 RuntimePlugin v1。补充协议兼容矩阵、错误码、超时预算、幂等要求、TLS 部署模板和插件开发者示例，并把 fake plugin 与契约测试整理为 Conformance Kit。第三方开发者实现服务后，应能运行同一套测试证明 GetInfo、Configure、generation、Decide 和事务完成符合要求。

　　第二阶段增加健康度和可观测性，但保持请求语义不变。可以增加延迟、允许/拒绝、超时、错误代际、未建模操作、Commit/Abort 失败和当前 generation 指标；增加被动故障状态和管理员诊断接口。健康探测不能把失败的安全插件自动切换成 bypass。

　　第三阶段再考虑插件链。需要先定义严格顺序、短路规则、结果合并和补偿责任。例如多个阻断型插件可以采用全部允许才放行，但多个事务插件的 Commit 顺序和中途失败补偿非常复杂。在没有形式化组合语义前，继续保持一个请求只命中一个权威事务插件更安全。

　　第四阶段才扩展协议插件和 Stream V1。先建立增量 Parser 与连接状态机，证明能处理拆包、合包、pipeline、服务端推送、半关闭和加密上层协议，再把完整操作交给 RuntimePlugin。不能为了尽快“支持 Redis 插件”而恢复每个 write 等于一条命令的错误假设。

　　第五阶段与分布式架构结合。Meta/Data Region 可以管理插件配置引用、代际和作用域元数据，Node 负责本地建立外部插件连接和执行决策。Raft 只复制确定性配置事实，不复制业务请求、插件 RPC、事务对象、请求体、连接或副作用。节点切换后新请求重新决策，已经开始的外部事务通过幂等 ID 和外部 Runtime 的恢复机制处理。

## 16. 分布式落地后的项目形态

　　如果 Data Region 共识、Meta Region 路由和 Node 生命周期按现在的边界成功落地，Threshold 会形成四层清晰架构：最下层是透明网络与 Stream 内核；其上是设备身份、Fingerprint 和连接级路由；再上是可插拔的协议与安全 Runtime；最外层是 Region 共识、分片元数据和运维控制面。四层的状态所有权不同，但通过稳定的计划、代际和接口连接起来。

　　这个组合具有较强的工程辨识度。透明代理解决“业务不改代码”，设备与连接计划解决“谁在访问什么”，插件 Runtime 解决“不同安全场景如何快速演进”，Region/Raft 解决“安全事实如何在多节点保持一致”。它不只是一个带 TLS 的转发器，也不只是传统 API Gateway，而更接近一套面向基础设施访问的安全数据面。

## 17. 项目最值得警惕的风险

　　第一是协议边界。如果连接级 Stream、HTTP 请求、Redis 命令和插件操作混为一谈，所有上层安全语义都会失真。第二是副作用一致性。插件允许、插件提交、后端成功不是天然原子，需要幂等、恢复和明确的不确定状态。第三是可用性放大。同步安全插件位于数据面关键路径，其延迟、超时和故障会直接影响业务，必须有清晰预算、容量和监控。

　　第四是分布式范围膨胀。Raft 不应复制连接和业务流量，Region 不应拥有 Listener 与插件进程；否则共识层会迅速被网络生命周期污染。第五是插件供应链与权限。将来第三方 Runtime 增多后，需要插件身份、证书、版本准入、配置签名、能力最小化和审计，不能因为进程外运行就默认可信。

## 18. 阶段性结论

　　当前 RuntimePlugin v1 已经把最重要的契约、代际、失败闭合和 SAGE 适配跑通，方向是成立的。下一步最有价值的工作不是马上增加很多插件类型，而是把这一条路径打磨成任何第三方都能实现、测试、部署和排障的正式扩展面，再逐步引入健康指标、Conformance Kit 和协议 Adapter。

　　分布式部分如果继续坚持“Node 拥有执行资源、Region 只拥有强一致安全事实、业务字节不进入 Raft”的边界，这个项目会从复杂的单机安全代理自然演进为现代化、可扩展的基础设施安全数据面。它的难度确实很高，但当前几个核心抽象——Stream、Node/Region、Security Runtime、通用 RuntimePlugin——已经开始形成彼此不冲突的层次，这是项目能够继续做大的关键。
