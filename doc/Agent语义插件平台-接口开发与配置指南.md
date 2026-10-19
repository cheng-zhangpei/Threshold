# Agent 语义插件平台：接口、开发与配置指南

## 1. 定位与本轮边界

本平台承载 Agent 通讯安全算法研发，而不是把所有算法写成 YAML 断言。Threshold 负责可信接入、协议还原、授权、扩展点编排及实际发送；独立微服务实现语义分析、内容清洗和最终校验。管理员通过配置选择实现、参数和顺序，不重新编译 Threshold。

原有基础 Policy 继续执行，不等同于本平台。基础 Filter 只能检查放行/拒绝；语义 Transform 能返回真正修改后的消息，并且最终后端收到修改后的内容。三类扩展点均支持多个插件，绝不把一个 Hook 独占绑定到一个实现。

本轮提供的是可运行的同步、完整消息处理框架和确定性默认算法。没有新增任意 TCP Chunk 或 SSE 的语义还原，没有实现大模型意图推理、多轮任务授权、完整提示注入防御或论文形式化证明。

## 2. 执行链与三类 Hook

已有协议 Adapter 先解析完整请求并完成受控路由；基础语义准入成功后，对匹配到 `semantic_profile` 的消息运行外部链：

1. Analyze 按配置顺序分析原始语义文档，累积 findings，不修改消息。
2. Transform 按配置顺序串行处理。B 看到 A 修改后的文档，不是另取一份原文独立清洗；每次返回都校验不可变消息布局。
3. Validate 按配置顺序检查最终文档，任一拒绝立即终止。前一个允许不覆盖后一个拒绝。
4. Threshold 将允许修改的文本写回原始协议对象，重新解析、授权及运行基础 Policy。RuntimePlugin 决策和公共 Sender 使用清洗后的正文及重新生成的事件。

响应在后端已经执行后运行相同的可配置链；校验失败时不交付客户端，但不能撤销后端效果。请求和响应可以选择不同 Profile，基础准入不因配置外部算法而消失。

本实现保守地在外部链前后都执行原有基础检查。若管理员在基础 Filter 中把某段文本设为直接拒绝，它不会先进入 Transform 被“修复”。希望脱敏后允许的数据，应交由语义插件处理，而不是同时在前置基础 Filter 中设为必拒绝。

## 3. 通讯契约与信任边界

正式接口为 `pkg/proto/agent_semantic.proto` 中的 `AgentSemanticPlugin` gRPC 服务，与原有事务型 RuntimePlugin 分开：

| RPC | 输入及职责 | 输出 |
| --- | --- | --- |
| GetInfo | 当前算法配置；预检配置、API 版本、就绪状态和扩展点能力 | 实现名、版本、API 版本、capabilities、ready |
| Analyze | 可信只读 context、当前 document、不可变 config、前序 findings | 新的 findings |
| Transform | 同上；document 为前一个清洗器的输出 | 修改后的 document 和 findings |
| Validate | 同上；document 为最终清洗结果 | valid 与 findings |

API 版本为 `threshold.agent.semantic.v1`。插件按实际支持声明 `analyze`、`transform`、`validate`，初始化时核对所有配置引用的能力。没有强行给语义算法套 Decide/Commit/Abort：本服务不执行工具或业务事务，不持有实际 Sender。

context 来自网关，包含 App、设备、请求路径、方向和协议等事实。正文中的 role、sender、Agent 自我描述均不是可信身份。当前 request_id 使用连接关联信息辅助定位，不能视为全局唯一操作号或重放去重凭据。

document_json 是结构化语义文本单元，不是 HTTP 报文：

```json
{
  "messages": [
    {"id": "/params/arguments/query", "text": "查询文本"}
  ]
}
```

ID 是核心分配的 JSON Pointer 定位标识，不是授权凭证。插件只能改 text，不能增删或重排单元、改 ID、角色、工具名、设备、目标和参数结构。每轮 Transform 都严格检查文档字段、重复键、UTF-8、数量、大小及布局，不等到整条链末尾才检查。

当前版本明确限制为字符串语义内容修改。可以进行脱敏、删除文本片段、替换污染上下文和改写工具参数中的字符串；不能添加/删除协议消息或工具调用，不能修改数值、对象结构、任务归属或路由。这不是任意结构化 AST 变换接口。后续若需要结构变换，须扩展版本化契约、权限与重编码规则，不能默默放开现有边界。

findings 由主端追加，插件来源由主端标记，不接受后续插件覆盖历史。来源认证不代表算法结论正确，findings 不授予权限；默认实现只输出原因码，不回显命中原文。当前 findings 供链内后续插件使用，没有新增持久化审计查询接口或自动画像封禁联动。

## 4. 协议映射和真实发送

自定义用户—Agent 封装开放 `messages[].content`；自定义 Agent—Agent 封装开放 `content`。MCP 请求开放工具 arguments 内现存字符串叶子，响应开放 text、structuredContent 内字符串及错误消息。A2A 开放文本 Parts 和错误消息。协议控制字段不进入可修改集合。

回填始终使用主端保留的原始对象，只把匹配 ID 的文本写入允许槽位。随后重新执行既有协议解析、身份绑定和 Policy。例如 URL 参数被算法改写到未授权 origin，最终参数规则仍然拒绝。

HTTP Adapter 根据最终正文重新生成 Content-Length，丢弃旧分块信息。修改正文后旧摘要、签名和响应缓存验证器不再可靠，相关头会移除，不伪造重新签名。需要端到端消息签名且不允许中间改写的业务不能直接启用 Transform，须先设计签名验证和重新签名契约。

两种接入模式继续共用操作执行器与 Sender；没有复制一套外部服务专用转发路径。Stream V1 没有新增增量语义解析，因此受语义保护 App 仍不能从不透明流绕过检查。

## 5. 配置与组合

配置片段见 `config/agent_semantic_service.example.yaml`，合并到完整 server.yaml 的 `security_runtime.semantic_parsers`。在原有匹配的 parser 上增加：

```yaml
semantic_profile: research-clean
```

基础 `profile` 仍选原有断言式检查，`semantic_profile` 选外部算法链，二者不是同一个字段。外部配置的核心结构如下：

```yaml
external_plugins:
  enabled: true
  fail_closed: true
  plugins:
    - name: baseline
      endpoint: 127.0.0.1:50061
      transport: insecure
      timeout_ms: 3000
      max_concurrency: 32
      config_json: {}
    - name: research-rules
      endpoint: 127.0.0.1:50061
      transport: insecure
      config_json:
        redact_patterns: ['INTERNAL-RESEARCH-MARKER']
        deny_patterns: ['EXECUTE-FORBIDDEN-ACTION']
  profiles:
    - name: research-clean
      timeout_ms: 15000
      analyze: [baseline, research-rules]
      transform: [baseline, research-rules]
      validate: [baseline, research-rules]
```

同一个远端服务可以提供多个配置实例，例如 baseline 做通用脱敏，research-rules 追加业务清洗。链按数组顺序执行，同一实例也可在多个 Hook 中出现。不配置 Analyze/Transform 可以做纯最终校验，但每个 Profile 至少要有一个 Validate。

每次 RPC 附带该 Runtime 代的配置，不修改远端全局活动配置，避免新代 Configure 覆盖正在执行的旧代。复杂算法服务可自行按配置摘要缓存不可变算法实例，但缓存键必须包含完整配置与实现版本，不能跨租户误用。

运行中沿用管理员 `adminctl reload` / `ReloadSecurityRuntime` 全量配置和版本控制；不是修改 bootstrap 文件就自动热加载。新本地 Runtime 激活失败保留旧代。分布式控制面仍采用既有先共识、后本地 apply 模型：共识提交与各节点外部依赖就绪不是一个原子事务，可能出现“已提交但节点 apply 失败”，不能把单机回滚测试外推为跨节点原子激活。集群升级必须保证各节点可达插件服务并验收 apply/readiness。

## 6. 默认算法及行为

独立入口 `cmd/semantic-plugin`，实现包 `server/security/semanticservice`。

默认 Analyze 报告敏感内容、显式拒绝模式及部分指令覆盖/外传启发式。可疑指令只产生 advisory，不自动把引用攻击样本的研究文本当成恶意。Transform 对邮箱、Bearer 凭据和部分凭据赋值做固定占位符脱敏，并追加管理员 `redact_patterns`。同一条原文上的重叠区间先合并，避免前一替换破坏后一匹配而残留敏感尾部。Validate 检查最终文档仍存在的敏感模式与显式 `deny_patterns`，命中则拒绝。

例如输入 `联系 user@example.test，INTERNAL-RESEARCH-MARKER`，baseline 先移除邮箱，research-rules 再移除内部标记，最终实际转发 `联系 [REDACTED]，[REDACTED]`。显式拒绝模式按最终文档检查；若某 Transform 把该模式删掉，Validate 就不再看到它。因此“原文出现即永久拒绝”的算法必须在 Analyze RPC 自身拒绝，或在后续 Validate 根据累积 findings 实现；默认实现没有把所有原文告警自动升级为拒绝。

这些算法是可测试的研发基线，不等于完整的凭据识别、语义清洗或任务意图判断。编码、隐喻、跨单元/多轮组合和未覆盖格式仍可能绕过，邮箱脱敏也可能改变合法业务参数。真实场景应配置更精确算法并验证功能损伤；不能把“未匹配”当成安全证明。

## 7. 研发一个新插件

先从 proto 生成客户端/服务端，实现需要的扩展点，并让 GetInfo 正确声明能力和检查算法配置。RPC 可以调用模型、规则系统或本地分析器，但不得自行执行业务工具。用标准 Document 读取文本，利用只读 context 和前序 findings 决定行为，不把输出风险等级当成权限。

Transform 返回完整 Document，保持消息布局，仅修改允许文本；Analyze/Validate 不能借回复替换正文。实现必须限制计算、并发、输出和日志，不把凭据、正文或第三方错误全文写入错误字符串。模型输入应把被检查文本标为不可信数据，但提示约束本身不构成防注入证明。

完成服务后，只在配置增加插件名称、端点、算法参数，再把名称追加到相应 Hook 数组，不需要修改 Threshold。若研究需要新的上下文、结构化修改或异步告警，先扩展公共契约；不要把未声明字段夹进 text 当隐式私有协议。

默认入口示例：

```bash
go run ./cmd/semantic-plugin -listen 127.0.0.1:50061
```

跨 Pod 部署使用 `-listen 0.0.0.0:50061 -cert /certs/server.crt -key /certs/server.key`，建议同时提供 `-client-ca` 要求客户端身份。Threshold 对应 `transport: tls`，配置 `tls.ca_file`、`tls.server_name`；启用 mTLS 时再配置 cert/key。插件服务不是自动被 Operator 创建的资源，需单独部署并挂载证书。

## 8. 故障与资源边界

只有显式 loopback IP 允许 insecure；非 loopback 需要 TLS。客户端每实例默认最多 32 个并发 RPC，满额立即拒绝，不在无限队列里等待。单 RPC 默认 3000ms，Profile 整链默认 30000ms；可配置但最高 120000ms。错误、超时、服务退出、畸形回复及缺失能力均 fail-closed，不自动重试模型或业务效果。

gRPC 取消能结束主端等待，不能强制杀死不合作远端进程的计算；远端仍须自行检查 context 和限制预算。服务入口提供并发与报文限制，非 root 容器可加只读根目录、移除 capabilities 和网络策略。mTLS 只认证服务身份，不证明算法可信。

Runtime 仍用旧有读写锁保持一次操作同代，慢模型请求会延迟配置发布。本轮增加有界链预算，没有改成无锁发布或异步任务系统，也没有多轮记忆数据库、跨请求 pending 关联或自动重放机制。

## 9. Review 路径与验证

先读 `pkg/proto/agent_semantic.proto` 理解四个 RPC，再读 `semanticpipeline/config.go` 和 `manager.go` 的有序编排、findings、deadline 及输出校验。随后读 `semantic/external.go` 看协议文本提取、回填和重新授权，最后看 `effect_executor.go`、`adapter_http.go` 确认实际 Sender 使用清洗结果。

默认算法从 `semanticservice/defaults.go` 开始，再看 `grpc.go` 与 `cmd/semantic-plugin/main.go`。核心测试为 `semanticpipeline/manager_test.go`、`semanticservice/*_test.go`、`semantic/external_test.go`、`external_semantic_runtime_test.go`；进程级验收为 `scripts/e2e_agent_dialogue.py run --semantic-suite`。

研发参考本项目调研体系中的内容来源、候选动作与权限分离思路，Astra 辅助建议保存在本机 `.cache/agent-plugin-research/semantic_hooks.md`，仅为研究审查，不作为运行放行依据。完成结果、命令及镜像见本轮测试记录。
