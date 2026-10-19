# Agent 语义安全 Framework：默认策略、配置及插件开发

更新说明（2026-10-19）：本文保留基础断言式 Filter 的开发方法；现已另增进程外 Analyze/Transform/Validate 有序多插件链，支持真正内容清洗。外部算法接口、配置及 Review 入口见 [Agent语义插件平台-接口开发与配置指南](Agent语义插件平台-接口开发与配置指南.md)。文中“只实现 Filter、没有内容改写”指该基础层，不再代表整个 AgentAdapter 的能力。

## 1. 当前实现范围

本轮在独立 AgentAdapter 后的公共执行链中加入可配置的 Filter Framework。入口仍为既有完整 HTTP 请求—响应，不增加 Mode2 专属或 Mode3 专属决策路径。基础两类解析器 user_agent_json、agent_agent_json 是项目自定义契约，**不是 MCP、A2A 或任意模型 API 的标准实现**。

2026-10-19 增补：已另行增加 `mcp_tools_json`、`a2a_text_json` 两个同步 JSON 安全子集，及 `action-policy`、`content-patterns` 组合检查。具体配置、版本及不兼容边界见《Agent协议插件与组合Policy-设计配置及验收.md》。它们不是给旧 JSON 契约改名，也不表示完整 MCP/A2A SDK 兼容。

数据面使用 `Manager.Evaluate` 固定执行 Parse、Authorize、Check。解析器还原字段；Authorize 根据认证设备及管理员绑定建立主体和通信范围；Check 执行默认规则与追加规则。通过后才把事件交给已有 RuntimePlugin 并执行 Sender。响应配置了相应解析器时，也在向客户端释放正文前执行同样的检查，但无法回滚后端已经产生的效果。

本轮只实现 Filter 扩展点。尚未实现 PreCheck、Observer、任意插件拓扑、内容改写或风险评分接口，不为了凑完整生命周期预先增加空实现。现有异步画像机制不因此自动获得 Agent 事件聚合能力。

## 2. 默认策略及兼容性

`semantic_parsers.identity.enabled: true` 时，匹配到的解析器即使不写 profile，也自动执行 default。显式指定 `profile: default` 与此相同。任意显式 profile 都要求身份策略开启，否则配置激活失败。为兼容上一版，未开启身份、也未指定 profile 的旧配置仍只解析，不产生“已通过安全校验”的保证。

default 是保留策略，不允许配置或同名开发插件替换。它与已有固定身份检查共同提供以下基础保障：

- 认证设备和 App 组合必须有管理员绑定；用户/Agent 主体类型必须符合入口类型。
- 获准通信对端来自配置，不相信正文自称身份；响应对端必须与本次请求一致。
- 用户输入只接受 user 与不可信 assistant 历史，响应只接受 assistant；不会把历史当已验证事实。
- 自定义 Agent 间消息类别只接受 message、reply，暂不开放 delegate；独立 MCP 工具调用子集还必须通过精确动作白名单及配置的参数策略。
- 单条 content 最多 16384 字节。这里不是总正文大小：总正文另受解析器预算约束，默认 256KiB，最多 128 条消息，每条还有解析层硬上限。
- 身份安全模式拒绝两类固定封装之外的字段，包括消息内未建模的 tool_calls 等；不能让后端从额外字段执行网关没有检查的另一项操作。仅解析兼容模式仍允许未知扩展字段，不具备此保证。
- 无法解析的 Generic/Stream 不能绕过保护；身份策略保护的 App 不放行未声明的 HTTP 路径。

这不是提示注入、恶意意图、任务所有权或工具权限的完整防御。签名验证、防重放和后端传输 TLS 也不由本轮默认规则提供。当前保守边界下，自定义 profile 只能追加约束，不能放开 default 禁止的消息类别和内容预算；未来开放委托或工具操作，应先补相应协议及授权模型。

## 3. Profile 配置与选择

配置仍位于 `security_runtime.semantic_parsers`。每个 parser 的 `profile` 决定该方向使用哪一组方法；选择来自管理员声明，不读取消息正文的 profile 字段。原有解析器重叠检查保证同 App、同方向、同一路径不同时选中多套声明。

```yaml
semantic_parsers:
  enabled: true
  # identity.bindings 按现有示例配置，此处省略，不是可单独运行的完整配置。
  identity:
    enabled: true
    bindings: []
  parsers:
    - name: user-input
      kind: user_agent_json
      app_id: agent-api
      path_prefix: /chat
      direction: request
      profile: research-dialogue
  profiles:
    - name: research-dialogue
      timeout_ms: 100
      filters:
        - name: required-claims
          args:
            fields: [task_id]
        - name: message-policy
          args:
            max_content_bytes: 8192
```

此配置的执行顺序为固定身份检查、default、required-claims、追加的 message-policy。它要求正文携带非空 task_id，并进一步将单条内容收紧为 8192 字节。**要求携带 task_id 不等于证明该任务属于调用者**，任务授权需独立实现。

上述空 bindings 不会放行任何设备；完整绑定、已有 App 和真实后端应参考 `config/semantic_parsers.example.yaml` 合并配置，不能覆盖部署配置。请求和响应可使用不同 profile；响应身份校验仍要求同作用域、同解析类型的请求绑定作为身份锚点。

最多配置 64 个自定义 profile，每个 1–16 个 Filter，同一 profile 内不允许重复 Filter 名。框架默认总预算 100ms，可配置 1–2000ms；default 与追加链共享该次检查的截止时间，不能给每个插件分别加一份预算。请求和响应是两次独立检查，不是共用整个业务往返的 100ms。

未知 profile、未知插件、重复配置、参数拼写错误、无效预算或参数类型错误都在激活前拒绝。关闭总解析开关属于管理员显式撤销保护，不是失败后的自动降级。

## 4. 内置规则参数

`message-policy` 检查每条消息的 content 大小，以及 Agent—Agent 的 kind。`max_content_bytes` 默认 16384，可设置为 1–16384；`allowed_kinds` 默认 message、reply，只能从这两个类别中选择非空且不重复的子集。对 user_agent_json 不检查 A-A kind，用户角色仍由固定身份授权约束。

`required-claims` 的 `fields` 支持 task_id、message_id、agent_id，要求所列字段非空且非纯空白。字段列表必须非空、不重复。应按解析格式选择适用字段：当前用户对话没有 message_id，强制该字段会使其全部拒绝，而不是自动创造字段。

这些规则没有访问外部网络、修改后端目标或发送请求的能力，也不基于自由文本关键词判定“安全”。

## 5. 开发接口与插件边界

```go
type Filter interface {
    Check(context.Context, OperationView) CheckResult
}

type FilterFactory func(json.RawMessage) (Filter, error)
```

工厂在构造配置代时验证参数并创建插件，Check 在每次匹配操作时执行。实例会被并发请求共享，必须支持并发，不能把当前请求的身份、消息或临时状态保存在实例字段中。稳定的只读规则数据可以保存在实例中。

OperationView 不公开可修改的原始消息。Context 返回不含正文的连接与作用域元信息；Events 每次返回副本，包含与 Claims 分开的配置背书身份。修改副本不能影响后续插件或真正发送的请求，也不能通过过滤插件改变路由。这个约束是接口约定和数据复制，不是对进程内恶意 Go 代码的沙箱隔离。

CheckResult.Status 支持 pass、deny、not_applicable、error。pass 只代表当前方法通过，任何 deny/error 或非法状态均终止当前操作，后面的 pass 不可覆盖；一个追加链全是不适用也会拒绝，而非空放行。

Code 应为稳定原因码，不包含正文、凭据或自由格式异常。框架限制原因码长度和字符，并转换 panic 为失败，但字符白名单不能证明插件不会输出敏感字符串，开发者仍须遵守此约束。

在 `DefaultRegistry` 中注册工厂即可让正常 Runtime 装配识别新实现。注册名不得重复。测试或独立装配也可以调用 `NewManagerWithRegistry` 注入注册表；构造后采用注册快照，后续修改注册表不改变正在运行的策略。增加新的 Go 实现需要重新构建二进制，管理员配置只选择和组合已注册实现，不支持上传任意代码或动态加载 Go 共享库。

开发者应优先使用 Evaluate 完成解析、身份及规则检查，不应把外部伪造的 Event.Identity 交给公开 Check 就认为完成认证。单独的 Parse、Authorize、Check 保留给内部组合与单元测试。

## 6. 超时、错误与外部 Runtime 的关系

进程内规则必须协作检查 context。框架在每个插件前后检查截止时间，过期后不再进入插件或后端；但不能强制杀死无限阻塞的 Go 方法。不用额外 goroutine 包装检查来伪造“已经超时”，以免请求不断产生无法清理的 goroutine。不可信或可能长时间阻塞的算法，应放在外部服务并使用 RPC 截止时间。

外部 RuntimePlugin 仍负责既有有状态决策，EffectExecutor 仍掌握 Decide/Commit/Abort 与唯一后端效果。Filter 不得自行调用 Sender 或另行提交事务。本轮没有新增外部语义 Filter RPC，也没有声称 SAGE 已接入这套新 Filter 接口；后续可增加一个显式桥接实现，不能直接把两套协议混在一起。

响应规则失败只扣留响应，不能撤销后端效果和已提交的插件状态。不要把请求与响应检查当成跨系统事务。

## 7. 控制面与持久化

Profiles、Filter 参数和 parser 的 profile 引用随完整 Runtime 配置进入现有控制面。`adminctl reload --config <本地文件>` 通过 ReloadSecurityRuntime RPC 提交文件内容，并带 expected_version，**不要求网关服务器先修改本地 YAML**。

本轮未新增逐 profile 的 CRUD RPC；更新粒度仍是完整 Runtime 配置。局部 App 更新保留整个语义配置。集群模式沿用已有 RuntimeConfigManager 的 Raft 提交与各节点安装流程，不新增共识组，也不把 Filter 实例、逐请求数据或画像历史放进配置共识。

策略参数在 Runtime 快照中深拷贝，包含嵌套参数和允许对端，避免调用方在发布后修改生效规则。非法配置不发布新代，旧版本写入不会覆盖新策略。已经进入某代 Runtime 的操作在该代完成；配置更新不能追溯撤销已发出的业务效果。

## 8. Review 与测试

阅读顺序：`semantic/semantic.go` 配置与解析作用域，`semantic/framework.go` 注册、构造、Evaluate 与串行执行，`semantic/filters.go` 两种内置规则，`effect_executor.go` 发送前和响应释放前的接入。独立 Adapter 与底层身份边界见 `AgentAdapter-通讯身份边界与Review路径.md`。

`semantic/framework_test.go` 覆盖默认规则、兼容模式、非法配置、短路拒绝、panic、非法返回、全不适用、上下文取消、协作截止、共享预算、注册快照与并发副本隔离。`security/semantic_framework_test.go` 使用真实 HTTP/gRPC，检查默认规则与追加字段约束发生在外部插件和后端前，及响应拒绝不释放正文。

`controlplane/semantic_framework_test.go` 验证默认允许、动态收紧、拒绝非法参数、数据库重新打开后仍拒绝、过期版本保护及显式恢复。`grpc/semantic_framework_test.go` 则跨越生成的管理客户端/RPC 边界，确认无权更新被拒绝，提交“必须带 task_id”后请求真的被阻止，补齐字段后恢复访问。该测试用回环明文 gRPC 验证控制逻辑，不算管理面 TLS 验收。

本轮不包含 Kubernetes 部署、三节点新规则故障验收、MCP 标准兼容性测试或高级攻击检测效果评估。

## 9. 本轮测试结果（2026-10-15）

最终代码的相关模块回归通过：

```text
go test ./server/security/... ./server/portrait ./server/controlplane ./server/grpc ./server/tcp_listener ./server/node ./server/region ./client/socks5 ./client/proxy ./pkg/config -count=1 -timeout=180s
```

并发检查、参数快照与示例配置校验、静态检查通过：

```text
go test -race ./server/security/semantic ./server/security ./server/controlplane ./server/grpc -run 'TestFramework|TestSemantic|TestAgent|TestIdentity|TestEffectExecutor|TestRuntimeAdaptersShare' -count=1 -timeout=180s
go test -race ./server/security/semantic ./pkg/config -count=1 -timeout=90s
go vet ./server/security/... ./server/controlplane ./server/grpc ./pkg/config
```

控制面真实 RPC 测试确认：默认策略下的请求可访问后端；管理员通过 ReloadSecurityRuntime 提交 required-claims 后，缺少 task_id 的请求被拒绝且不增加后端调用次数；补齐字段可恢复访问。无效管理员凭据及过期 expected_version 均不能改变规则。数据库关闭、重新打开后的恢复测试也确认收紧后的规则仍生效。

固定格式检查的最终回归还覆盖顶层隐藏 system_prompt、消息内隐藏 tool_calls 的拒绝，不能只凭标准字段合法就放行未建模字段。原有仅解析模式保持兼容，但不能据此宣称具有相同保护。

使用最终源码构建 Linux Server/adminctl，在 WSL 运行既有 `scripts/e2e_mode3_stream_v1.sh`，结果为 `MODE3_E2E_ALL_PASS`。脚本尾部缺失 CA 的报错属于预期拒绝用例，不是运行失败。该项验证既有 Hook、Stream 和 Legacy 通信兼容性；它不是 Stream Agent 语义检查或 MCP 支持的验收。

Windows 的真实回环 HTTP/gRPC 测试在允许本机套接字的执行环境完成。本轮没有发布镜像、更新 Kubernetes 或推送 Git 提交。
