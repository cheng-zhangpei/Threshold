# AgentAdapter：通讯身份边界与 Review 路径

最新语义算法扩展：除基础 Filter 外，已支持进程外、有序多插件 Analyze/Transform/Validate 链及双向内容清洗，见 [接口开发与配置指南](Agent语义插件平台-接口开发与配置指南.md)。身份/工具/路由边界保持由内核掌握，外部算法不能改写。

后续已增加默认基础策略和可注册的语义 Filter，见 `Agent语义安全Framework-默认策略与插件开发.md`。本文描述的身份及传输边界继续有效；消息完成身份授权后还须通过该检查框架。

2026-10-19：新增 MCP 工具调用、A2A 无状态文本消息子集及组合 Policy；最新范围以 `Agent协议插件与组合Policy-设计配置及验收.md` 为准。下文“两类 JSON”指最初的自定义消息契约，不表示项目永远只有两种解析实现。

## 1. 本轮目标与调用链

本轮增加独立 `AgentAdapter`，不把 Agent 身份授权继续堆在普通 HTTP Adapter 中。当前两类 JSON 消息仍通过 HTTP 请求—响应承载：AgentAdapter 优先选择显式配置的业务入口，复用 HTTP 的路由、跨应用校验、字段清洗与响应编码，并复用统一 EffectExecutor、RuntimePlugin 和 Sender。没有另建 Mode2 专用或 Mode3 专用的 Agent 决策分支。

在 Runtime 的分发层，先判断 AgentAdapter，再判断普通 HTTP，最后才是不透明协议的 Generic。识别依据是管理员声明的 App 和路径，而不是正文中是否出现 agent、system 或 tool 等单词。直接调用普通 HTTP Adapter 也不能处理已保护作用域；没有完整消息边界的 Generic/Stream 继续拒绝受保护 App。

这不代表 Mode3 v3 Stream V1 已能还原 HTTP、SSE 或任意模型协议的操作。当前功能可用于能够向共享 Runtime 提交完整 HTTP 请求的路径；启用前必须确认实际接入路径。基础 Adapter 没有被删除，普通未受保护 App 仍按原逻辑工作。

## 2. 通讯安全分层，而非“加一个解析器就全安全”

客户端到 Threshold 的既有 TLS 保护该段传输的机密性和完整性；mTLS 或 dynamic_key 的既有认证机制建立设备身份。TLS 本身不能证明正文中 sender、agent_id 或 role 的真实性。AgentAdapter 不修改这些握手，也不提供无根信任的自动身份协商。

本轮新增管理员声明的设备身份绑定：使用网关提供的 DeviceUUID 和路由得到的 AppID，查出该设备在该应用代表的租户、主体及允许访问的 Agent。不能由客户端 Header、请求正文或握手 Target 自行决定租户与主体。前提是调用 Runtime 的入口已经真正完成设备认证；绕过入口直接构造内部 ForwardRequest，不是对外认证 API。

网关到插件的保密性依赖 Sidecar 中现有的传输配置，跨主机部署应使用校验证书的 TLS；不能把测试中的 insecure 配置当生产推荐。网关到真实业务后端仍沿用当前 Sender 的 TCP 连接，**本轮没有新增后端 TLS，因此不能声称整条链路端到端加密**。明文后端应限制在受信网络并控制直达权限；若需要跨不可信网络，应先落实后端 TLS、可信隧道或其他明确的传输保护。

绑定是管理员对“设备代表谁、可访问哪个逻辑 Agent”的配置背书，不是远端 Agent 的密码学身份证明。后端仍须正确实施租户/Agent 分发与隔离，且不能允许攻击者绕开网关直达后端。单个设备凭据被多个本地进程共用时，网关无法据此分辨各进程；细粒度身份需要后续独立凭据或签名方案。

## 3. 配置及默认拒绝规则

配置示例见 `config/semantic_parsers.example.yaml`。`security_runtime.semantic_parsers.identity` 为可选策略；不配置或 `enabled: false` 保持仅解析模式，事件不产生已绑定身份。启用时，消息解析配置也必须启用。

每个 binding 包括 `device_uuid`、`app_id`、`tenant_id`、`subject_id`、`subject_kind` 和 `allowed_peers`。主体类型仅允许 user 或 agent。设备与 App 的组合必须唯一；允许对端必须是显式非空列表，不提供通配放行。标识拒绝空值、控制字符和过长输入。当前最多 4096 个绑定，每个绑定最多 128 个对端。

身份策略启用后，所有配置了解析器的 App 均默认拒绝没有声明的 HTTP 路径，无绑定设备也拒绝。若同一后端还需开放普通 API，应拆成明确的 App 入口，而不是依赖业务端路径别名来绕过保护。配置关闭属于管理员主动关闭保护，不是自动降级。

响应身份检查必须有同 App、同路径前缀、同解析类型的请求绑定。这样调用者在后端产生效果之前即可被检查；响应也能固定到本次请求实际访问的对端，而不是只检查它属于某个宽泛的白名单。

配置走已有 Runtime 完整 YAML 更新、验证、代际发布和持久化入口。本轮未新增单独的身份 CRUD RPC。Reload 深拷贝绑定和对端列表，失败不发布新代；删除 App 前须先移除解析与身份引用。已建立流的排空要求仍适用。

## 4. 两类消息各自检查什么

用户—Agent 通道要求 user 类型绑定，正文 `agent_id` 必须显式指向获准 Agent。输入支持 user 消息以及不可信的 assistant 历史；system、tool 等高权限角色暂不接受。允许 assistant 历史不等于网关证明该历史真实，后端不能把它作为已验证的工具结果或授权证据。输出仅接受 assistant 角色，且 Agent 必须与本次请求一致。

Agent—Agent 通道要求 agent 类型绑定。请求 sender 必须等于设备所绑定的主体，recipient 必须在其对端白名单中；响应 sender 必须是本次请求的对端，recipient 必须回到本次调用者。即使另一个 Agent 也在白名单里，也不能在响应中偷偷更换对端。

这只是通信主体与访问范围授权，并不证明某个 task_id 的所有权，不证明 delegate 消息具有委托权限，也不授予工具执行权。消息结构合法、发送方匹配、对端获准以后，仍须通过原有跨应用策略和 RuntimePlugin 决策。

## 5. 插件与画像如何消费身份

事件继续保留 `Claims.Trusted=false`；不会把正文声明原地改成可信。授权成功后，另附 `VerifiedIdentity`，内容为租户、调用主体、主体类型和本次对端。插件协议通过新增可选 `bound_identity` 传递相同事实，与 `claimed_*` 字段分开。

旧插件可以忽略这个 Protobuf 扩展，因此兼容并不意味着旧插件具备 Agent 检测能力。网关本地的身份拒绝不依赖插件是否理解新字段；更复杂的内容检测、委托和工具授权仍需实现相应插件策略。

画像未来可以使用该绑定提供的租户/主体作为聚合键，但本轮尚未自动累加 Agent 历史、评分或封禁，仍沿用上一轮同桶、不同前缀的存储接口。不能直接拿正文 sender 或 agent_id 注册/覆盖画像。

## 6. 失败时序与尚未解决的攻击

请求结构、身份或对端检查失败时，不调用插件，不访问后端。通过后才按既有 Decide/Commit 协议执行效果；响应检查发生在后端效果之后、向调用者释放正文之前。错误响应可以被扣留，但已经发生的后端效果不能回滚。Commit 是插件状态提交，不等同于后端事务开始。

本轮修正了 HTTP 请求路径重编码：授权使用已解码、规范化路径，发送前重新进行 URL 转义，避免 `%3f`、`%23` 或转义换行被拼成另一种请求行语法。重复的 Content-Type/Content-Encoding 声明也拒绝，显式非 JSON 的 Agent 请求不放行。

仍不具备消息级防重放、签名、跨节点 Agent 身份注册、完整提示注入检测、工具调用权限图、任务委托链验证或恶意内容效果保证。TLS 记录层防篡改也不能阻止已认证调用者在另一条合法请求中重复提交同一个业务消息。

## 7. Review 与测试入口

先看 `runtime.go` 中 Adapter 装配与分发，再看 `adapter_agent.go` 的作用域选择，以及 `adapter_http.go` 的共用安全链与禁止回退检查。随后看 `semantic/identity.go`：配置绑定、授权、响应锚点和深拷贝。最后沿 `effect_executor.go` 查看身份校验如何在 Decide/发送之前执行，及响应如何在释放之前校验，再核对 `runtimeplugin/manager.go` 和 `runtime_plugin.proto` 的字段边界。

`semantic/identity_test.go` 覆盖纯授权、非法配置、配置复制和并发；`adapter_agent_test.go` 用真实本机 HTTP 后端和 gRPC 插件验证绑定透传、身份伪造、越权对端、角色伪造、未声明路径、响应换对端、Reload 撤权与禁止普通 HTTP 回退。`controlplane/semantic_config_test.go` 验证完整配置更新、单 App 更新保留身份声明及数据库重新打开后的实际拒绝行为。

## 8. 本轮验证记录（2026-10-15）

以下相关模块回归通过，涵盖原有 Adapter、插件与发送层、画像、控制面、Mode2/Mode3 入口和配置：

```text
go test ./server/security/... ./server/portrait ./server/controlplane ./server/grpc ./server/tcp_listener ./server/node ./server/region ./client/socks5 ./client/proxy ./pkg/config -count=1 -timeout=180s
go test -race ./server/security/semantic ./server/security ./server/controlplane -run 'TestIdentity|TestAgent|TestSemantic|TestEffectExecutor|TestRuntimeAdaptersShare' -count=1 -timeout=180s
go vet ./server/security/... ./server/controlplane ./pkg/config
```

使用本轮源码构建的 Linux Server/adminctl，在 WSL 执行既有 `scripts/e2e_mode3_stream_v1.sh`，结果为 `MODE3_E2E_ALL_PASS`。这证明未开启 Agent 功能的既有真实 Hook、Stream 和 Legacy 链路保持兼容；Agent 新功能的身份及插件交互由上述真实 HTTP/gRPC 集成测试验证，不把兼容脚本算作 Stream Agent 检测验收。

未执行 Kubernetes 重新部署、镜像发布或新的攻击算法效果实验；测试通过不等于覆盖所有真实模型 API、所有 Agent 协议或端到端安全。
