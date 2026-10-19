# Agent 语义解析器与同桶画像：配置、边界及测试

后续已新增独立 AgentAdapter 和可选设备身份绑定，最新授权边界见 `AgentAdapter-通讯身份边界与Review路径.md`。本文保留解析格式、资源预算与同桶存储说明；不启用身份策略时仍为仅解析模式。

2026-10-19：新增标准协议安全子集和组合 Policy，见 `Agent协议插件与组合Policy-设计配置及验收.md`。新协议必须启用身份保护，不沿用旧自定义 JSON 的仅解析兼容模式。画像自动聚合和历史风险算法不在此次协议扩展中实现。

## 1. 本轮实现与统一处理链

本轮在公共 EffectExecutor 中接入两类可配置的解析器：`user_agent_json` 处理用户与单个 Agent 的对话封装，`agent_agent_json` 处理 Agent 间消息封装。两者共享事件结构、配置发布和执行链，不按 Mode2/Mode3 各实现一遍。

Mode2 与 Mode3 Legacy 请求—响应进入 Runtime 后，AgentAdapter 选择已声明的 Agent 路径并复用 HTTP 解析和固定策略，再将完整操作交给 EffectExecutor。后者执行请求语义解析及可选身份授权，将规范化事件交给已有 RuntimePlugin Decide，并按既有前置/后置提交模式触发 Sender。配置响应解析时，还会在业务响应释放前解析完整响应正文。

本轮语义解析的含义是“还原可观察字段”，不是判定自然语言是否恶意。响应阶段当前提供结构校验和事件提取，尚未增加独立的响应语义安全插件 RPC。已有 HTTP 授权、身份头注入及字段清洗保持原职责。

## 2. 两种独立消息格式

这是项目明确约定的第一版 JSON 封装，不宣称兼容任意模型 API、多模态消息或 A2A 标准。

用户—Agent 消息：

```json
{
  "agent_id": "assistant-a",
  "task_id": "task-1",
  "messages": [
    {"role": "user", "content": "请整理这份材料"}
  ]
}
```

`messages` 必须是非空数组，每条消息的 `role`、`content` 必须是非空字符串；`agent_id`、`task_id` 为可选字符串。响应绑定使用相同封装，例如一条 `role` 为 `assistant` 的消息，不自动识别供应商特定的 `choices` 或 SSE delta 格式。

Agent—Agent 消息：

```json
{
  "message_id": "message-1",
  "task_id": "task-1",
  "sender": "agent-a",
  "recipient": "agent-b",
  "kind": "delegate",
  "content": "请检查子任务中的引用来源"
}
```

这六个字段均为必填的非空字符串。`kind` 是消息声明，不自动获得委派许可。用户对话和 Agent 间消息由两个独立解析函数处理，避免将角色、接收方与委派关系混为一谈。

两种解析器均允许额外字段，但额外字段也参与结构预算和重复键检查；已知字段类型必须严格匹配。规范化事件不代表保存了正文中的全部字段，也不自动理解未知字段中的工具调用。

## 3. 配置方法

示例片段位于 `config/semantic_parsers.example.yaml`。合并到真实 `server.yaml` 中的 `security_runtime.semantic_parsers`，不要直接覆盖已有应用和后端。

```yaml
security_runtime:
  semantic_parsers:
    enabled: true
    parsers:
      - name: user-agent-input
        kind: user_agent_json
        app_id: agent-api
        path_prefix: /chat
        direction: request
        max_body_bytes: 262144
      - name: collaboration-input
        kind: agent_agent_json
        app_id: agent-api
        path_prefix: /collaboration
        direction: request
        max_body_bytes: 262144
```

`app_id` 必须引用已有应用，不能由消息正文指定。`path_prefix` 按路径段匹配，`/chat` 匹配 `/chat/turn`，不匹配 `/chatty`。`direction` 只能为 `request` 或 `response`；输入和输出需要分别声明，可以为同一路径配置不同方向。

列表中的解析器绑定即为启用项；移除某项可停止该绑定，全局 `enabled: false` 关闭本组解析。名称必须唯一，同 App、同方向的路径作用域不能重叠。未知种类、无效路径、未声明 App、非法方向及超预算配置在配置激活时拒绝。

正文默认上限为 256KiB，可配置范围为 1 字节至 1MiB；每条内容最多 64KiB，标识字段最多 256 字节，最多 128 条消息。JSON 额外限制嵌套深度、对象字段数与总节点数，拒绝尾随文档和任意嵌套层的重复键，避免不同组件对同一正文采用不同解释。

当前不支持应用层 gzip 等内容编码。命中请求检查时，压缩请求会在访问后端前拒绝；命中响应检查时，压缩响应不会释放给客户端。外层代理 TLS 的解密也不能解开应用自己的 HTTPS 隧道。

## 4. 配置更新与防绕过

解析配置进入既有 Runtime 配置结构、克隆、合并和控制面 YAML 持久化路径；不另建配置更新通道。Runtime Reload 验证整代配置后才发布，失败保留旧代。控制面更新 App 时保留解析声明；删除仍被解析器引用的 App 会拒绝，需要先显式解除绑定。

这不表示本轮新增了单独的解析器 CRUD RPC，或已经在线验证三节点的所有新行为；沿用的是已有完整 Runtime 配置更新入口。

Generic 与 Stream V1 当前没有这些协议的增量消息解析能力。只要 App 有任一语义绑定，这两条不透明路径便对该 App 保守拒绝，避免通过换协议跳过检查；即使绑定只针对某个 HTTP 路径，连接阶段也无法证明流量不属于该路径。未配置语义绑定的其他 App 不受影响。

PlanStream 与 DialStream 均检查当前保护要求。二者之间若 Reload 开启解析，实际拨号阶段仍会拒绝旧计划。已建立的旧 Stream 不会因为配置变更就自动获得语义检查；切换受保护业务前应先排空并重建相关旧会话。以后增量解析落地后再逐步恢复这些 App 的流式接入，不能把此轮拒绝行为说成已经支持 Stream Agent 检测。

## 5. 事件与插件边界

统一 Event 区分网关提供的 AppID、ConnectionID、DeviceUUID，以及正文自称的 AgentID、TaskID、Sender、Recipient、Role 等 Claims。Claims 的 `Trusted` 始终为 false。正文出现 `system` 或管理员名字不会授予权限，也不会自动污染真实 Agent 的画像。

请求事件通过新增的 `PluginOperation.semantic_events` 字段送给既有 gRPC 插件；字段使用 `claimed_*` 名称，认证设备仍从 `PluginRequestContext` 读取。新增字段是可选扩展，旧插件可以忽略，因而不能仅凭旧插件激活成功就宣称它实现了 Agent 安全检测。

响应事件随 Runtime 的结果返回，保留方向标识，为后续统一分析提供输入。当前不把原始对话自动写入画像、不在日志打印内容，也没有因为结构解析成功就产生“安全通过”的算法结论。

## 6. 双层画像：同桶、分前缀

继续使用同一个 `storage.BucketPortraits`。连接摘要沿用历史键格式以保持现有数据兼容；Agent 快照使用 `agent/profile/v1/<tenant>/<agent>` 命名空间，其中租户与 Agent 分段使用 base64url 编码。新记录不建独立数据库或新桶，也不借机迁移全部历史连接记录。

存取接口为 `GetAgentProfile(tenantID, agentID)` 和 `PutAgentProfile(tenantID, agentID, profile)`。调用方必须提供可信身份绑定，不能直接传消息内自称的身份。快照包含身份、会话/消息/工具调用/告警计数与首末观察时间，存储层校验大小、身份一致性、计数和时间范围。

Put 原子替换完整快照，重复保存不会累加计数；它不提供并发读改写聚合。旧连接恢复只跳过准确识别的 Agent 键，不因笼统过滤一个字符串前缀而忽略损坏的连接证据。Agent 自身记录损坏时，Get 返回错误。

本轮只建立同桶存取边界，尚未把解析事件自动归并为可信 Agent 历史、未新增 Agent 封禁算法，也未将这些画像证据加入 Raft 共识。后续先解决可信 Agent/租户绑定，再接有界事件聚合与异步判断。

## 7. Review 路径

先看 `server/security/semantic/semantic.go` 的配置及统一事件，再看 `json.go` 的两类消息提取与输入预算。然后沿 `runtime.go` 的代际装配进入 `effect_executor.go`，检查请求解析如何发生在插件和发送前，响应解析如何发生在释放前。

随后看 `runtimeplugin/manager.go` 与 `pkg/proto/runtime_plugin.proto`，确认自称字段与认证上下文没有混淆。最后看 `server/portrait/agent.go` 和 `recovery.go`，确认同桶隔离及历史恢复兼容。

测试入口包括 `semantic/semantic_test.go`、`semantic_runtime_test.go`、`portrait/agent_test.go`、`controlplane/semantic_config_test.go`。第一版重点验证结构正确、防绕过和状态兼容；攻击识别效果需要独立数据与后续算法实验，不能从本轮结构测试推导。

## 8. 本轮测试记录（2026-10-15）

相关模块回归通过：

```text
go test ./server/security/... ./server/portrait ./server/controlplane ./server/grpc ./server/tcp_listener ./server/node ./server/region ./client/socks5 ./client/proxy ./pkg/config -count=1 -timeout=180s
```

并发检查覆盖语义解析、统一执行器、画像快照和控制面更新；另单独运行语义包的完整 race 测试，避免按测试名称筛选遗漏用例：

```text
go test -race ./server/security ./server/security/semantic ./server/portrait ./server/controlplane -run 'TestSemantic|TestEffectExecutor|TestAgentProfile|TestRuntimeAdaptersShare' -count=1 -timeout=150s
go test -race ./server/security/semantic -count=1
go test -race ./server/security -run '^TestSemantic' -count=1
go vet ./server/security/... ./server/portrait ./server/controlplane ./pkg/config
go test ./cmd/server -run '^TestIntegration_' -count=1 -timeout=120s
```

上述命令均成功退出。新增场景包括两类解析器独立选路、不可信身份透传、真实 gRPC 插件收到事件、合法消息仍须插件批准、畸形与超限 JSON 在访问后端前拒绝、响应解析失败不释放正文、压缩正文保守拒绝、配置更新失败保留旧代、旧 Stream 计划不能绕过新保护、同桶画像与历史连接恢复共存，以及控制面配置持久化后重新打开数据库恢复保护。Windows 下真实回环 HTTP/gRPC 测试需允许本机套接字访问；受限沙箱中的套接字权限错误不计为业务测试结果。

使用本轮源码交叉编译 Linux Server 与 adminctl 后，在 WSL 运行既有 `scripts/e2e_mode3_stream_v1.sh`，结果为 `MODE3_E2E_ALL_PASS`。该脚本验证真实 Hook 链路、HTTP/Redis 转发、半关闭、非阻塞连接、会话矩阵、Legacy v1/v2 及认证/指纹/路由拒绝场景。此项使用默认关闭语义解析的配置，证明既有链路兼容性；不能据此宣称 Stream V1 已具有 Agent 语义解析能力。

本轮没有执行新镜像发布、Kubernetes 集群验收、外部 SAGE 服务验收或攻击识别算法效果评测。Agent 画像目前只完成存储接口，未自动接入事件聚合与封禁。
