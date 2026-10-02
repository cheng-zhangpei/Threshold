# Security Runtime 外部插件化设计与实现

## 1. 文档状态与适用边界

　　本文描述 Threshold 当前已经实现的外部 Security Runtime 插件框架，评审基线为通用 gRPC 契约、配置驱动的插件管理器、HTTP Legacy 数据路径集成、原子重载、运行状态查询，以及面向既有 SAGE Runtime 的独立适配器。文中“已实现”仅指上述代码和测试覆盖的范围，不代表任意第三方微服务自动兼容，也不代表 Stream V1 已具有通用的 HTTP、Redis 或 MySQL 增量解析能力。

　　外部插件是安全决策点，不拥有 Threshold 的 TLS Listener、设备认证、指纹、Node/Region 路由、后端连接池或实际业务副作用。Threshold 先完成可信路由和协议解析，再将经过本地配置约束的上下文与操作发送给插件；插件只返回允许或拒绝及一个事务标识。真正的后端调用仍由 Threshold 执行。

　　当前通用插件路径接入 HTTP Legacy Adapter。Mode3 Stream V1 仍保持连接级 RoutePlan 和原始 TCP 字节流语义，不把任意 Chunk 误当作完整 HTTP 请求发送给插件。若以后要在 Stream V1 上执行操作级插件决策，必须先引入有边界、可增量解析、可处理拆包合包的协议 Adapter。

## 2. 设计目标

　　插件化的第一目标是把写死在 Threshold 进程内的特定策略运行时依赖，收敛为一套稳定、可版本化的 gRPC 契约。配置文件决定启用哪个插件实例、连接哪个微服务端点、使用哪一代外部配置、保护哪个应用与路径，以及如何把经过信任的请求事实映射为插件操作。Threshold 主进程不再依赖某个 Runtime 的内部状态机、标签模型或业务实现。

　　第二个目标是保证安全失败闭合。受插件管理的作用域内，未知操作、配置错误、端点不可达、超时、协议版本不匹配、代际不匹配、插件返回未指定决策、允许但未返回事务标识、提交或终止失败，均不能隐式绕过插件并访问后端。首版只接受 fail-closed 的事务型插件，不提供 fail-open 开关。

　　第三个目标是让重载具备清晰的代际边界。新配置在后台完成语法校验、连接、能力握手、外部配置下发与 Ready 检查，全部成功后才替换当前 Runtime；任一步失败都关闭临时连接并继续使用旧代际。每个外部实例使用“插件名称与 generation 的组合”作为实例标识，避免失败重载覆盖正在服务的旧实例。

## 3. 通用 gRPC 契约

　　权威协议定义位于 `pkg/proto/runtime_plugin.proto`，包名和 API 版本均为 `threshold.runtime.plugin.v1`。任何由 `runtime_plugins` 配置启用的外部微服务都必须实现 `RuntimePlugin` 服务，并声明 `transactional_decision_v1` 能力。服务包含六个 RPC：`GetInfo`、`Configure`、`GetStatus`、`Decide`、`Commit` 和 `Abort`。

　　`GetInfo` 用于启动握手。Threshold 校验远端返回的插件种类、API 版本和能力集合，防止把错误服务或不兼容版本接入安全链路。插件种类必须与配置中的 `kind` 完全一致，API 版本必须与当前协议一致，能力集合必须包含事务决策能力。

　　`Configure` 在构建新 Runtime 代际时调用。Threshold 读取 `config_file` 的原始字节，以配置声明的格式和 generation 下发给插件，不解释第三方配置内容。单个配置文件上限为 1 MiB。插件必须完成自身校验并返回 Ready 以及完全一致的 active generation；随后 Threshold 再调用 `GetStatus` 复核该实例仍处于相同代际的 Ready 状态。只有两次检查都成功，新插件管理器才可参与原子发布。

　　`Decide` 接收由 Threshold 构造的可信请求上下文和操作。请求上下文包括请求标识、连接标识、设备 UUID、应用 ID、已解析目标和协议；操作包括命名空间、名称、方法、规范化路径、参数 JSON 和可选的合法 JSON 请求体。插件不得把这些字段解释为拥有 Listener 或路由控制权，它只能依据约定策略返回允许或拒绝。允许结果必须携带事务标识和当前 active generation，拒绝结果不触发后端调用。

　　`Commit` 与 `Abort` 完成事务决策。Threshold 在每次调用中同时发送实例标识、预期 generation、事务标识和请求标识；插件必须验证代际和事务归属。提交或终止返回失败、超时或错误代际时，Threshold 将其视为安全错误，不把失败结果伪装成成功。

## 4. 配置模型与选择规则

　　`security_runtime.sidecar_pipeline` 是外部 Runtime 的部署入口，拥有 Sidecar 名称、端点、传输方式、TLS、超时、阶段与失败策略；`security_runtime.runtime_plugins` 是通用插件的语义入口，拥有 `kind`、generation、外部配置、提交模式、作用域和操作映射。每个启用插件必须绑定一个启用的、`type: runtime_plugin`、`stage: transactional`、fail-closed 的 Sidecar，不能自行与 Sidecar 冲突地声明 endpoint、transport 或 timeout。这样 SAGE 与未来 Runtime 都通过同一 Sidecar 生命周期进入 Security Runtime。

```yaml
security_runtime:
  sidecar_pipeline:
    enabled: true
    fail_closed: true
    sidecars:
      - name: sage-runtime
        type: runtime_plugin
        endpoint: 127.0.0.1:50062
        transport: insecure
        stage: transactional
        enabled: true
        timeout_ms: 1000
  runtime_plugins:
    enabled: true
    fail_closed: true
    plugins:
      - name: sage-support
        sidecar: sage-runtime
        kind: sage
        enabled: true
        fail_closed: true
        generation: 2026-08-12-demo-1
        config_file: A:/personal_project/SAGE/sage/runtime/examples/support_domain.yaml
        config_format: yaml
        commit_mode: before_effect
        scope:
          app_id: support
          path_prefix: /v1/support
        operations:
          - method: POST
            path: /v1/support/{ticket_id}/send
            namespace: ops
            name: send_slack
            params:
              ticket_id: path.ticket_id
              channel: body.channel
```

　　上例的明文传输只适用于本机开发。生产配置应在 Sidecar 上改为 `transport: tls` 并提供受信 CA；需要双向认证时还应提供客户端证书和私钥。正式设计说明书不复制整份 `server.yaml`，本段只展示插件字段之间的关系，权威默认值和校验仍以 `pkg/config/security.go`、`server/security/sidecar/pipeline.go`、`server/security/runtimeplugin/config.go` 和实际部署 YAML 为准。

　　插件选择先依据 Threshold 已确定的 AppID，再依据规范化后的绝对路径前缀。相同 App 下的两个插件作用域不得相互包含或重叠，避免一次请求出现多个权威决策者。进入某一受管作用域后，请求的方法和路径必须匹配一个已声明操作；未建模操作直接拒绝。作用域之外的请求可以 bypass 通用插件，但仍需经过原有 Security Runtime 授权与路由。

　　操作路径支持整段路径参数，例如 `{ticket_id}`，不接受通配符、部分参数或重复参数。参数选择器只支持 `path.<name>`、`body.<field>` 和 `literal:<text>`。请求体字段只从合法 JSON 对象提取；缺失字段、类型不适合或无法提取均导致请求失败闭合。该限制避免插件依据未经本地约束的任意客户端字段选择动作。

## 5. 数据路径和事务语义

　　HTTP Adapter 首先完成协议检测、路径规范化、App 路由、跨应用授权、敏感字段清理和可信身份处理。在访问实际后端之前，Adapter 将可信上下文交给通用插件管理器。插件拒绝、通信失败、超时、代际不一致或未建模操作均直接返回安全拒绝，后端计数和副作用不得发生。

　　`before_effect` 是默认提交模式。插件允许后，Threshold 在调用后端前提交事务；提交失败时会尽力终止未完成事务并阻止后端调用。它适合 SAGE 这类需要先固定状态迁移、再执行外部动作的运行时。需要注意，提交成功后后端仍可能失败，此时已经提交的状态不能假装回滚，必须由插件策略或业务补偿处理。

　　`after_effect` 模式先执行后端调用。后端失败时 Threshold 调用 `Abort`；后端成功后再调用 `Commit`。它适合只有在副作用成功后才确认状态的插件，但提交失败会形成“后端已经成功、插件状态未确认”的不确定结果，因此外部微服务必须使用幂等事务标识并提供可运维的恢复能力。当前接口不声称提供跨插件与后端的分布式原子事务。

　　首版配置校验允许多个互不重叠的插件实例，但一个请求最多命中一个插件。RuntimePlugin 是唯一的外部安全决策数据路径；旧 `sage_domains` 本地 Resolver/Enforcer 兼容路径已删除，避免同一次动作被两个事务模型重复决策。

## 6. 重载、TLS 与运维状态

　　Runtime Reload 对外部插件采用完整构建后交换。新代际先创建独立 gRPC 连接，完成 `GetInfo`、`Configure` 和 `GetStatus`，再与 Router、Pool、授权和 Adapter 一起发布。发布完成后关闭旧管理器连接；构建失败时关闭临时管理器，旧 Runtime、旧 generation 和存量请求继续按原规则工作。已进入旧 Adapter 的请求持有旧对象，不会被半途改成新配置。

　　gRPC 客户端支持 TLS 1.2 及以上、独立受信 CA、服务端名称校验和可选客户端证书。`insecure` 必须显式写入 Sidecar 配置，不能由 TLS 失败自动降级。启动时的健康门禁由 `GetInfo → Configure → GetStatus` 构成：只有远端契约兼容、配置成功且 Ready/generation 一致时才发布 Runtime。当前尚未实现独立的持续健康探测、熔断和拓扑调度，不应把启动 Ready 误写成运行期高可用健康检查。日志和状态接口只输出插件名称、所属 Sidecar、种类、端点、generation、配置 SHA-256、提交模式、作用域和 Ready，不输出外部配置正文、Token、事务内部数据或业务请求体。

　　管理员可通过 `adminctl runtime-status` 查看每个外部插件的 Ready、generation、配置摘要和作用域。Server 启动及 Reload 日志会记录插件代际和发布结果，用于区分本地配置错误、远端不兼容、远端未 Ready、决策超时和事务完成失败。

## 7. SAGE Runtime 适配器

　　既有 SAGE Runtime 实现位于相邻的 `A:/personal_project/SAGE` 项目，并提供自己的 gRPC 协议。Threshold 主进程不直接绑定该专用协议；`cmd/sage-runtime-plugin-adapter` 作为独立微服务，在北向实现通用 `RuntimePlugin`，在南向调用 SAGE 的 `SageRuntime`。这样，SAGE 只是通用契约的一种实现，新 Runtime 无需复制 SAGE 的 domain、agent、tool 或标签模型。

　　适配器收到 `Configure` 后，把外部配置解释为 SAGE manifest，校验 `domain_id` 和 `domain_version`，调用 SAGE `LoadDomain`，并要求验证状态为 VERIFIED 且版本与 Threshold generation 一致。`Decide` 将通用操作的 namespace 和 name 映射为 SAGE agent 和 tool，将参数 JSON、方法、路径、应用 ID 和合法请求体传给 SAGE；SAGE 的 decision ID 映射为通用事务标识，`Commit` 和 `Abort` 继续转发。

　　当前 SAGE Runtime 以 `domain_id` 作为状态键。为了不破坏 Threshold 的原子重载，适配器拒绝使用同一 domain ID 覆盖仍在服务的不同 generation。升级 SAGE manifest 时应使用新的 domain ID，或滚动部署独立的 SAGE/Adapter 实例后再切换 Threshold 配置。该限制是当前 SAGE 存储模型的真实边界，不应在文档中描述为无缝同 ID 热替换。

　　开发环境可先启动 SAGE，再以 `-allow-insecure` 启动本机适配器；生产环境不得依赖该开关，必须为适配器入站 gRPC 配置证书、私钥和可选客户端 CA。适配器到现有 SAGE 服务的连接当前按本机可信边界使用明文 gRPC，跨主机部署前还需要为 SAGE 原生服务补充 TLS 或放入受保护的服务网格通道。

## 8. 测试证据

　　通用契约和管理器测试覆盖真实 gRPC 连接、能力与代际握手、配置下发、允许、拒绝、提交、参数提取、作用域外 bypass、作用域内未知操作拒绝、危险配置和重叠作用域校验。HTTP 数据路径测试覆盖允许后提交、拒绝不触达后端、通用插件与旧 SAGE 路径互斥，以及新插件代际构建失败后旧代际继续生效。

　　SAGE Adapter 单元测试覆盖 manifest 配置、通用操作到 agent/tool 的映射、Commit/Abort 和 generation mismatch。真实跨进程端到端测试使用 SAGE 项目的 Python gRPC Runtime、Go Adapter、Threshold HTTP Adapter 和后端服务，验证 `read_ticket` 允许并提交后，后续受 taint 约束的 `send_slack` 被 SAGE 拒绝且后端调用计数不增加。

　　本次已通过 `go test ./server/security/... -count=1`、`go test ./server/grpc ./pkg/proto ./pkg/config`、三个命令入口构建、插件专项 race 测试及真实 SAGE 跨进程端到端。全仓 `go test ./... -count=1` 还暴露出若干与本功能无关的历史测试接口漂移，以及 `cmd/server` 中两个与当前指纹和限流配置不一致的旧断言；它们不影响上述插件专项通过结论，但在作为全仓绿色门禁前必须另行修复。

## 9. Review 路径

　　建议按“协议—配置—生命周期—数据路径—适配器—运维—测试”的顺序 review。协议入口为 `pkg/proto/runtime_plugin.proto`；配置约束和远端管理位于 `server/security/runtimeplugin/config.go` 与 `server/security/runtimeplugin/manager.go`；Runtime 构建、互斥和原子交换位于 `server/security/runtime.go`；HTTP 调用与事务时机位于 `server/security/adapter_http.go`。

　　SAGE 兼容实现位于 `server/security/runtimeplugin/sageadapter/server.go` 和 `cmd/sage-runtime-plugin-adapter/main.go`。配置装配位于 `pkg/config/security.go`、`server/security/config.go`、`server/security/sidecar/pipeline.go`、`server/security/runtimeplugin/config.go` 与 `config/server.yaml`；状态与运维入口位于 `pkg/proto/proxy.proto`、`server/grpc/handler.go`、`cmd/server/main.go` 和 `cmd/adminctl/main.go`。

　　专项测试入口为 `server/security/runtimeplugin/manager_test.go`、`server/security/runtimeplugin/sageadapter/server_test.go`、`server/security/runtime_plugin_data_path_test.go`、`server/security/runtime_plugin_sage_e2e_test.go`、`pkg/proto/runtime_plugin_smoke_test.go` 和 `server/grpc/sage_runtime_status_test.go`。Review 时应重点确认受管作用域内没有 bypass、后端调用与 Commit/Abort 顺序符合配置、generation mismatch 一律拒绝、失败 Reload 不替换旧代际，以及任何日志都没有输出外部配置正文和敏感载荷。

## 10. 后续演进边界

　　下一阶段可以补充插件健康探测、可配置重试与熔断、幂等恢复工具、SAGE 南向 TLS、插件进程身份授权和更细粒度指标，但不能以重试掩盖非幂等事务。需要支持多插件流水线时，应先定义明确的排序、合并、短路和补偿协议，不能简单让多个插件同时修改同一安全事实。

　分布式改造中，外部 Runtime 插件仍属于 Node 本地执行资源，不进入 Data Region Raft 日志。共识层可以保存可重放的策略版本引用或配置代际元数据，但业务请求、gRPC 事务、插件连接、后端连接和请求体都不进入 Raft。Node 切换或 Region Leader 变化时，新请求重新建立本地插件决策；已经开始的外部副作用不宣称跨节点迁移。

　　逐阶段代码 Review、测试门禁、插件分类、不可插件化的信任根、Conformance Kit、插件链组合语义及与 Region/Raft 的长期关系，另见 `doc/runtime_plugin_review_path_and_evolution.md`。该文档作为本实现后续评审和演进决策的主入口。
