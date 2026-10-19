# Agent 协议插件与组合 Policy：设计、配置及验收

日期：2026-10-19。

后续增补：协议解析和基础 Policy 之上，已经增加独立微服务实现的语义 Hook 平台。`profile` 仍选择基础 Filter，新增 `semantic_profile` 选择 Analyze/Transform/Validate 有序算法链，支持清洗后实际发送。参见 [Agent语义插件平台-接口开发与配置指南](Agent语义插件平台-接口开发与配置指南.md)；本文关于“编译时已有实现”的描述仅适用于协议解析器和本地基础 Filter。

## 1. 本轮目标与定位

AgentAdapter 是统一的 Agent 安全业务入口，不只是协议解码器。它沿用公共 HTTP 路由、跨 App 授权、字段过滤、外部 RuntimePlugin 和 Sender；内部按管理员配置的 App、规范路径前缀和请求/响应方向选择协议及安全策略。不靠正文关键字、User-Agent 或客户端自报 Profile 选择策略。

原有 `user_agent_json` 和 `agent_agent_json` 契约保留。本轮增加 `mcp_tools_json` 与 `a2a_text_json` 两个受限协议插件，以及可组合的动作参数策略和内容模式策略。未绑定的普通 App 继续走原 Adapter。已开启身份保护的 App，其未声明路径、不透明 Generic 和没有增量解析能力的 Stream V1 路径仍拒绝，避免“不匹配”变成绕过。

“可配置插件”指热切换编译时已有实现及参数，不是从 YAML 上传 Go 动态库或任意代码。可信协议实现统一注册在 `defaultProtocols()`；Filter 实现注册在 `DefaultRegistry()`。新实现可以增加协议和检查方法，不需要复制 Mode2/Mode3 数据面。

## 2. 共同结构与职责

`ProtocolPlugin` 同时提供配置校验、协议还原和协议特有的动作授权。各协议还原出共同的 `ProtocolOperation`：协议及选定版本、保留类型的 JSON-RPC ID、方法、精确动作名、参数 JSON、Context 声明、配置对端和结果类型。动作事实不等于操作许可；正文声明保留在 `Claims`，管理员配置对端保留在 `ConfiguredPeer`，最终授权身份另存 `VerifiedIdentity`。

内核固定完成设备/App 绑定和 Peer 白名单；协议插件不能通过返回 Pass 取代这些检查。请求顺序为完整消息解析、身份与动作授权、默认 Filter、追加 Profile、外部 RuntimePlugin、Sender。响应若被保护，则在已有后端事务收尾后检查 HTTP 承载、JSON-RPC 关联、响应角色及追加 Filter，再交回客户端。响应拒绝不能回滚后端效果。

公共协议动作通过现有 RuntimePlugin gRPC 的 `PluginSemanticEvent.protocol_operation` 传给外部安全微服务。字段是向后兼容的 protobuf 增量；旧插件会忽略新字段，因此不能宣称旧插件已经执行了新动作策略。请求侧外部插件能看到动作；本轮没有新增外部插件的响应决策 RPC。

## 3. 支持范围

| 插件 | 本轮接受 | 明确不接受 |
| --- | --- | --- |
| 原有两类 JSON 契约 | 项目定义的用户对话和点对点 Agent 消息 | 不将其叫作 MCP/A2A |
| MCP tools JSON | 2025-11-25 `tools/call`，同步 HTTP POST JSON 请求与 JSON 响应；文本 content、对象 structuredContent、规范错误结果 | 初始化/通知、tools/list、其他方法、stdio、批处理、SSE、资源/图片/音频及扩展字段 |
| A2A text JSON | 0.3.0 `message/send`，请求 `role=user`、响应 `role=agent`，仅 Message 与 text Parts | Task、已有 taskId/contextId、文件/data Part、流式方法、metadata/extension、配置及回调字段 |

以上是安全子集，不是完整协议服务器或 SDK 透明代理。未经裁剪的标准 SDK 往往先执行初始化、发现或附带额外配置，会被拒绝；不能宣称其可以不改动直接接入。后续扩展须补齐相应的生命周期、任务归属、增量分帧和权限机制，而不是忽略未知字段。

MCP 请求必须带 `MCP-Protocol-Version: 2025-11-25` 和 `Content-Type: application/json`。两类入口均只接受 POST。响应必须为 HTTP 200、JSON 内容类型；JSON-RPC error 或 MCP `isError:true` 不会伪装成工具成功，而是在事件中分别标记 `rpc_error`、`tool_error`。HTTP 200 只表示承载成功。

公共 Sender 在读取消息体前检查新协议响应头，拒绝 SSE、非 JSON 和非 200，避免无限流卡住事后解析。响应绑定可配置 `response_timeout_ms`：0 使用 30000ms，显式值为 1..120000ms；该预算覆盖取得上游连接后的写请求和读响应，连接池拨号仍受原拨号预算约束。响应 `max_body_bytes` 默认为 256KiB、最高 1MiB；额外给原始 HTTP 头/分块编码最多 64KiB 的线上预算。响应过大或超时关闭连接，成功回池前清除 deadline，避免把旧请求期限带给下一次调用。

## 4. 核心安全边界

所有嵌套层拒绝重复 JSON 键，限制正文、字符串、深度、字段及值总数，拒绝尾随文档。标准协议字段按显式许可表校验；工具 `arguments` 是业务参数对象，由动作 Policy 进一步约束，不能误当成协议扩展字段忽略。

JSON-RPC ID 保留字符串与数字的类型差异，数字仅接受安全整数；null、布尔、小数、指数及过大整数拒绝。响应锚点来自同一调用栈上已经授权的请求，绑定协议、ID、方法、动作和配置 Peer。不同请求不共享 pending map，也不凭消息 ID 授权。关联检查不是重放去重或 exactly-once 执行。

A2A 的 `role=user` 是协议角色，并不证明调用者是自然人；真实主体仍由设备/App 绑定决定。Task/Context 的主体归属尚未维护，所以本轮拒绝已有任务访问，也拒绝返回另一任务或 Context。正文不能用角色或任务 ID 自行提权。

## 5. Policy 配置与组合

完整片段见 `config/agent_protocol_plugins.example.yaml`。配置分三层：`parsers` 定义匹配范围、协议及选定 Profile；`identity.bindings` 定义实际设备对应的主体、允许对端和动作；`profiles[].filters` 顺序组合检查。标准协议必须有相同 App、路径、协议、Peer 的请求/响应配对。

`allowed_actions` 精确匹配，例如 `tools/call:search`、`message/send`，不支持通配。空列表不会开放全部动作。MCP 的工具名称及远端 annotations 不会授予权限；工具名未知，即使格式合法也会拒绝。

默认内容预算和身份检查不能被自定义策略替换。多个追加 Filter 为“都必须通过”，前一个 Pass 不能覆盖后一个 Deny/Error。参数错拼、未知 Filter、重复 Profile、错误正则等在发布前拒绝。Filter 查看的是事件副本，不持有 Sender；修改副本不会改变后续插件或真正发送的字节。

`action-policy` 按动作选择规则，拒绝不在 `allowed_arguments` 中的参数、缺少必需参数及类型错误。未指定的允许参数默认只接受字符串，`argument_types` 可以显式指定 string、number、integer、boolean；嵌套对象和数组尚不支持。`url_arguments` 要求字符串 URL，禁止 userinfo、模糊主机、反斜杠、控制字符，按完整 scheme/host/port 精确比较 `allowed_origins`。

这里的 URL 检查只验证工具参数声明，不负责远端工具实际如何联网；不提供 DNS 重绑定、跳转链、实际连接 IP 或任意隐藏 URL 的防护。它也不负责路径权限、金额、调用次数或参数枚举。这些能力必须通过新增明确规则或外部 RuntimePlugin 完成，不能据本轮结果宣称已解决 SSRF。

`content-patterns` 用 Go RE2 正则扫描还原内容，可组合英文指令覆盖、敏感信息外泄等特定模式。它会检查文本而非只检查字段，但仍是启发式匹配，不理解任务意图；转述、隐喻、编码和多轮组合均可能绕过，也可能误伤引用攻击样本的正常研究请求。规则需管理员配置和业务调优，不能宣传为论文级提示注入防御。工具请求检查参数 JSON，文本回复及 structuredContent 都纳入内容检查。

## 6. 动态配置、共识与发布

沿用已有 `ReloadSecurityRuntime` gRPC 和 adminctl 全量 Runtime 配置入口，无新增单项策略 CRUD。管理员先获取当前版本，以 expected-version 提交完整配置；校验通过才进入既有本地/CAS 或 Raft 发布路径。未经授权、旧版本、无效插件不会覆盖现行保护。

```bash
adminctl reload -server <管理入口> -config <完整server.yaml> -expected-version <当前版本>
```

adminctl 将本地文件内容发送到控制面，不让 Server 从管理员的本地路径读取文件。更新是完整 `security_runtime` 的替换，必须保留路由、身份、插件及其他需要继续生效的配置。成功不等于所有在途操作被取消；集群即时生效仍受现有 strict/relaxed 安全模式及 apply 边界约束。

当前 Runtime 用读锁让一次操作持有同一代组件，Reload 等旧操作退出后再发布，不混用新旧策略解释请求与响应。代价是慢请求会拖延配置发布；本轮没有改成无锁快照/引用计数，也没有承诺抢占在途后端效果。进程内 Filter 的超时依赖协作检查 context，Go 无法强杀阻塞插件；有强隔离需求的算法应放到已有带 RPC 截止时间的外部 RuntimePlugin。

Operator 继续协调资源与现有 App/成员变更，不自动把每个 Agent Policy 变成 CRD 字段。初始公共 YAML 中的完整策略会保留到派生节点配置；运行中修改策略仍用网关控制面。改 bootstrap ConfigMap 不等于已运行 Pod 自动热加载。本轮没有修改 Raft 算法，也没有做新的多节点策略故障验收。

## 7. 研发依据与模型辅助边界

本轮参考项目调研中的“统一安全入口、区分内容来源、把候选动作与权限分离、组合插件”的体系思路；没有实现其形式化模型、完整任务授权或预测算法。组里 `gpt-6-astra` API 分别辅助审查架构与协议威胁，只发送公开协议和抽象设计，建议经人工/代码约束和测试复核，不直接作为放行依据。一次辅助请求返回 524，单主题有限重试后完成；运行网关不依赖这个研发 API。

协议依据固定版本：[MCP Tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)、[MCP Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)、[A2A 0.3.0](https://a2a-protocol.org/v0.3.0/specification/)。来源与权限分离的参考是 [CaMeL 原论文](https://arxiv.org/abs/2503.18813)，本轮不是 CaMeL 的实现，也未复现其安全结论或实验指标。

## 8. Review 路径

1. `server/security/adapter_agent.go`、`adapter_http.go`：匹配和承载限制，复用公共安全链。
2. `server/security/semantic/semantic.go`：按作用域选插件、配对及配置校验。
3. `protocol.go`：共同契约、MCP/A2A 还原、响应锚点与子集限制。
4. `identity.go`：设备/App 绑定、精确动作和对端授权；声明与已验证身份分离。
5. `framework.go`、`action_policy.go`：默认基线、追加 Policy、参数类型/URL/内容规则。
6. `effect_executor.go`、`runtimeplugin/manager.go`：副作用时序和公共 gRPC 事件。
7. `protocol_runtime_test.go`、`server/grpc/protocol_config_test.go`：真实后端、动态变更及恢复证据。
8. `operator/internal/resources/bootstrap_test.go`：公共策略不被节点配置生成器吞掉。

验收命令、镜像和最终结果见同目录的本轮测试记录。
