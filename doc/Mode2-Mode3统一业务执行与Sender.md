# Mode2 与 Mode3 统一业务执行和 Sender

> 状态：Runtime 启用时的生产业务路径已统一。此次不修改 Mode2 动态密钥协商，也不把 Stream V1 的 TCP Chunk 误当成完整业务操作。

## 1. 改造原因

改造前，Mode3 Legacy 在完成握手和指纹准入后直接调用 `Runtime.Process`，而 Mode2 的 `ProxyStream` 会先把已允许请求交给 `OutputBuffer/DispatchManager`，随后再次调用 `Runtime.Process`。旧 OutputBuffer Sender 和 Runtime Adapter 都可能访问后端，因此同一个请求存在产生两次业务效果的风险。

此外，HTTPAdapter、GenericAdapter 和 Stream V1 分别持有部分拨号与连接处理逻辑，后续新增协议 Adapter 时容易再次形成独立连接池或绕过 App 后端约束。

本次改造把“传输入口”“安全业务执行”和“后端效果”划为三个明确层次。Mode2 和 Mode3 保留不同握手与帧协议，但不再维护两套 Runtime 和发送语义。

## 2. 统一后的调用边界

Mode2 gRPC 路径为：设备连接上下文与指纹准入完成后，ProxyStream 解析一个完整操作，旧画像和风险规则只执行前置决策。允许结果不再进入旧 Sender，而是进入公共 `OperationExecutor`。Executor 调用同一个 Security Runtime，由 Runtime 选择 HTTPAdapter 或 GenericAdapter，Adapter 完成安全决策和报文准备，最后交给统一 Sender 产生一次后端效果。

Mode3 Legacy 路径为：Listener 负责 TLS、Legacy 握手、指纹、帧读取和状态帧编码；一个完整 Legacy 帧直接进入相同的 `OperationExecutor`。因此 HTTP 路由、跨 App 白名单、字段过滤、身份注入和 RuntimePlugin 逻辑与 Mode2 完全共用。

Mode3 Stream V1 不把 Chunk 送入 HTTPAdapter。它仍在连接建立阶段执行 Node、Region、Fingerprint 和 `PlanStream`，随后通过 Runtime 暴露的 `StreamDialer` 请求统一 Sender 打开专属目标连接。该连接不进入空闲池，所有权交给 StreamSession，但目标必须属于已解析 App 的 Backend，并沿用 App 的 source binding 和拨号超时。

## 3. Sender 的协议策略

统一 Sender 是唯一允许 Runtime Adapter 产生后端网络效果的组件。统一并不意味着把所有协议强行使用同一种响应读取方式。

HTTPAdapter 调用 `RoundTripHTTP`。Sender 使用 HTTP/1.1 的 Content-Length、chunked 或关闭语义识别完整响应；只有仍可复用的连接才返回 App 隔离连接池。

GenericAdapter 调用 `RoundTripOpaque`。没有增量协议解析器时，Sender 无法确认 Redis、MySQL 或自定义协议的响应边界，因此采用写入、半关闭、受限读取和关闭连接的保守策略。该路径只适合一次请求响应式 Legacy 帧，不提供 Redis pipeline、pub/sub 或 MySQL 长会话语义。

Stream V1 调用 `OpenStream`。Sender 校验 AppID 和 Target 的绑定关系，并创建一个不复用的专属 TCP 连接。StreamSession 随后负责双向 Chunk、半关闭、EOF 和背压。这样 Stream V1 仍支持 Redis pipeline、服务端推送等长连接语义，但在没有协议增量解析器前只具备连接级安全能力。

## 4. 旧路径如何处理

Runtime 启用时，`OutputBuffer` 只通过 `Record` 保存已经成功执行的操作，供 `PullApproved` 和审计读取；它不会再次调度旧 Sender。DispatchManager 新增 decision-only 模式，画像和风险规则仍可产生阻断或告警，但允许结果的实际后端效果只由公共 Executor 和 Sender 执行。

Runtime 显式关闭时，原有 OutputBuffer Sender 和 Listener direct-forward 仍作为兼容路径保留，避免破坏现有 Mode1/Mode2 无 Runtime 配置。它们不是新的生产架构，也不会与 Runtime Sender 同时执行。后续若决定 Runtime 成为强制 Base Runtime，可以再删除这两个兼容分支。

## 5. 本次未修改的边界

Mode2 的认证和密钥协商没有变化。此次只合并认证成功之后的业务执行路径。

Mode2 仍以一条 ProxyRequest 表示一个完整业务操作；Mode3 Stream V1 仍以 Chunk 表示字节流片段。二者不能在没有协议解析器时共享 HTTP、Redis 或 MySQL 的操作级 Adapter。

RuntimePlugin 目前只在 HTTPAdapter 能形成完整 HTTP 操作时执行。Stream V1 不能把任意 Chunk 交给插件做 L7 Decide。

## 6. 测试证据

新增 `OperationExecutor` 测试验证 Runtime 只调用一次，并统一区分策略拒绝和后端故障。新增 Mode2 防回归测试启用真实 OutputBuffer Sender，同时注入计数 Runtime：请求完成后 Runtime 调用次数必须为一，旧后端调用次数必须为零，且 PullApproved 仍保留一条记录。

连接层测试验证 Stream 专属拨号只允许当前 App 声明的 Backend，未知 App 或越权 Target 会在拨号前拒绝。Security、gRPC、TCP Listener 和 Upstream 的定向测试及 race 测试均通过。

现有 `scripts/e2e_mode3_stream_v1.sh` 已完整通过，覆盖 Stream V1 HTTP、Redis、half-close、非阻塞 connect、110 并发会话，Legacy v1 mTLS、Legacy v2 dynamic-key，以及认证、指纹、RoutePlan 和 TLS fail-closed 场景。

## 7. Review 路径

1. 阅读 `server/security/executor.go`，确认两个传输入口只获得统一的成功、策略拒绝和执行失败结果。
2. 阅读 `server/grpc/handler.go` 的 `ProxyStream`，确认 Runtime 路径调用 `DispatchManager.Decide` 而不是会发送请求的 `Enqueue`。
3. 阅读 `server/dispatch/manager.go` 与 `server/dispatch/worker.go`，确认 decision-only 任务在过载时 fail-closed，且不会进入 OutputBuffer Sender。
4. 阅读 `server/security/runtime.go`，确认 HTTPAdapter、GenericAdapter 和 StreamDialer 共享同一个 Sender。
5. 阅读 `server/security/sender.go`，分别检查 HTTP、Opaque 和 Stream 三种正确的连接生命周期。
6. 阅读 `server/security/upstream/pool_manager.go` 的 `DialDedicated`，确认 App 与 Backend 绑定校验和 source binding。
7. 阅读 `server/tcp_listener/listener.go`，确认 Legacy 进入 OperationExecutor，Stream V1 通过 Runtime StreamDialer 建连。
8. 最后阅读 `server/grpc/unified_runtime_path_test.go`、`server/security/executor_test.go` 和 Upstream 专属拨号测试。
