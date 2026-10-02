# Threshold RuntimePlugin 开发指南（v1）

## 1. 目的与适用范围

　　本指南面向要为 Threshold 开发进程外 Security Runtime 的开发者。RuntimePlugin v1 是事务型安全决策扩展点：Threshold 负责设备认证、可信路由、应用隔离、协议解析、后端连接和最终副作用；插件只接收一个已确定的操作，返回允许或拒绝，并在允许时维护事务状态。

　　SAGE 是该接口的参考实现。它通过 `sage-runtime-plugin-adapter` 将自身原生 gRPC 服务适配为 RuntimePlugin v1。新插件不需要模仿 SAGE 的 domain、agent 或 tool 概念；只需要实现同一份 northbound gRPC 契约。

　　当前 v1 仅接入 HTTP 的完整请求边界。Mode3 Stream V1 仍是连接级 TCP 流，不能把任意数据块交给操作级插件。

## 2. 系统边界

```text
HTTP Client
  → Base Security Runtime（认证、路由、授权、字段过滤）
    → RuntimePlugin Manager（选择操作、生成可信参数）
      → Sidecar Binding（endpoint、TLS、timeout）
        → 你的 RuntimePlugin gRPC 服务
    → Base Security Runtime（实际后端副作用）
```

　　插件不得修改 AppID、Target、后端地址、连接池、客户端 socket 或 Region/Raft 状态。插件收到的上下文是不可变的安全事实；它的权力仅限于允许、拒绝和自身事务状态。

## 3. 必须实现的 gRPC 接口

　　协议文件为 `pkg/proto/runtime_plugin.proto`，包名和 API 版本固定为 `threshold.runtime.plugin.v1`。服务必须实现六个 RPC：`GetInfo`、`Configure`、`GetStatus`、`Decide`、`Commit` 与 `Abort`。

　　`GetInfo` 必须返回：`name` 等于部署配置中的 `kind`，`api_version` 等于 `threshold.runtime.plugin.v1`，并在 capabilities 中包含 `transactional_decision_v1`。任一项不一致都会使 Threshold 拒绝激活。

　　`Configure` 接收一个 `instance_id`、明确的 `generation`、配置格式和不透明配置字节。配置由运营人员指定的 `config_file` 提供，Threshold 不解析其语义。插件必须完成自身校验与加载后才返回 `ready=true`，并且 `active_generation` 必须严格等于请求 generation。

　　`GetStatus` 是 Configure 后的第二道 Ready 校验。它必须按 `instance_id` 返回同一 generation 的 Ready 状态。当前实现只有这个启动/Reload 就绪门禁；没有持续健康探针、自动故障转移或熔断器，插件不可把它们当作已存在能力。

　　`Decide` 处理一次已匹配的业务操作。返回 `ALLOW` 时必须返回非空 `transaction_id` 和准确 `active_generation`；`DENY` 应提供可用于审计的简短 `reason`。未知 instance、generation 不一致、非法 operation、无法处理或超时都应失败闭合，不得伪造允许结果。

　　`Commit` 和 `Abort` 都必须校验 instance、expected generation、request ID 与 transaction ID 的关联。两者应可安全重试：重复 Commit/Abort 不能破坏状态，且应返回与首次完成一致的成功或可识别的终态。

## 4. 事务语义

　　插件配置中的 `commit_mode` 决定 Threshold 与后端的顺序。`before_effect`：Threshold 在后端调用前 Commit；Commit 失败时后端绝不执行。Commit 成功后即使后端失败，也不能把已持久化的安全事实当作可回滚。`after_effect`：Threshold 先调用后端，后端失败时 Abort，后端成功后 Commit；因此可能出现“后端已成功而 Commit 失败”的不确定状态。

　　这不是分布式事务。插件必须用 `request_id`、`transaction_id` 和 generation 设计幂等、状态查询、过期清理与人工恢复。不要假设网络断开代表后端没有执行，也不要把 Abort 误当成能够撤销已经成功的 Commit。

## 5. 配置与 Sidecar 绑定

　　插件不拥有 endpoint、TLS 或 timeout。它必须通过 `sidecar` 绑定一个部署实体；Sidecar 必须启用，类型必须为 `runtime_plugin`，阶段必须为 `transactional`，并且 fail-closed 必须为 true。

```yaml
security_runtime:
  sidecar_pipeline:
    enabled: true
    fail_closed: true
    sidecars:
      - name: risk-runtime
        type: runtime_plugin
        endpoint: 10.0.0.18:7443
        transport: tls
        tls:
          ca_file: /etc/threshold/ca.pem
          cert_file: /etc/threshold/client.pem
          key_file: /etc/threshold/client-key.pem
          server_name: risk-runtime.internal
        stage: transactional
        enabled: true
        timeout_ms: 500

  runtime_plugins:
    enabled: true
    fail_closed: true
    plugins:
      - name: production-risk-check
        sidecar: risk-runtime
        kind: risk-engine
        enabled: true
        fail_closed: true
        generation: 2026-08-29-v1
        config_file: /etc/threshold/plugins/risk-engine.yaml
        config_format: yaml
        commit_mode: before_effect
        scope: {app_id: support, path_prefix: /v1/support}
        operations:
          - method: POST
            path: /v1/support/{ticket_id}/send
            namespace: ticket
            name: send
            params:
              ticket_id: path.ticket_id
              channel: body.channel
```

　　同一 App 内插件作用域不能重叠；每个插件至少需要一个 operation。参数只允许 `path.<name>`、`body.<field>` 与 `literal:<text>`。受管作用域内没有匹配操作时 Threshold 会拒绝请求；只有完全位于作用域外的请求才会 bypass。

## 6. 推荐实现骨架（Go）

```go
type Server struct {
    pb.UnimplementedRuntimePluginServer
    mu sync.RWMutex
    instances map[string]*instance
}

func (s *Server) GetInfo(context.Context, *pb.PluginInfoRequest) (*pb.PluginInfoReply, error) {
    return &pb.PluginInfoReply{
        Name: "risk-engine", Version: "1.0.0",
        ApiVersion: "threshold.runtime.plugin.v1",
        Capabilities: []string{"transactional_decision_v1"},
    }, nil
}

func (s *Server) Configure(ctx context.Context, req *pb.PluginConfigureRequest) (*pb.PluginConfigureReply, error) {
    // 校验并加载 req.Configuration；仅在完整成功后原子发布实例。
    // 保存 instance_id 与 generation 的不可变关联。
    return &pb.PluginConfigureReply{Ready: true, ActiveGeneration: req.Generation}, nil
}

func (s *Server) Decide(ctx context.Context, req *pb.PluginDecisionRequest) (*pb.PluginDecisionReply, error) {
    // 先验证 instance/generation，再验证 operation；ALLOW 必须创建事务。
    return &pb.PluginDecisionReply{Decision: pb.PluginDecision_PLUGIN_DECISION_ALLOW,
        TransactionId: "durable-txn-id", ActiveGeneration: req.ExpectedGeneration}, nil
}
```

　　参考完整实现：`server/security/runtimeplugin/sageadapter/server.go`。其中 northbound 为上述通用协议；SAGE 的 domain 装载和原生 RPC 仅位于适配器 southbound，不泄漏到 Base Security Runtime。

## 7. 启动、Reload 与关闭

　　Threshold 为每个 generation 创建独立实例 ID，格式为 `插件名称@generation`。激活严格按 `GetInfo → Configure → GetStatus` 执行。任何一步失败，新 Runtime generation 不发布，旧 generation 继续处理请求。插件应将 Configure 视作“构建并原子发布本地新代际”，不能半更新正在服务的状态。

　　Reload 后旧插件连接会由 Threshold 关闭。插件自身应支持重复 Configure、重复 Close 后的资源释放，以及短时间内旧、新实例并存。若插件不能让同一个逻辑域并行承载不同 generation，应像 SAGE Adapter 一样明确拒绝该升级形态，并要求新域标识或滚动实例。

## 8. 安全与运维要求

　　生产必须使用 TLS 或 mTLS；`insecure` 仅限受保护的本机开发边界。插件日志不得输出配置正文、认证材料、完整请求体或敏感参数。应记录 instance ID、generation、操作名、允许/拒绝、耗时和事务终态，并保持与 Threshold `key=value` 风格一致。

　　插件应对 RPC 设置自身截止时间，容量规划需把同步 Decide/Commit/Abort 计入业务请求关键路径。Threshold 的 timeout 是调用预算，不等于能够取消插件内部任意计算；插件必须自行支持 ctx 取消和资源上限。

## 9. 交付前 Conformance Checklist

- GetInfo 返回正确 kind、API 版本与 `transactional_decision_v1`。
- Configure 与 GetStatus 对同一 instance/generation 返回 Ready。
- generation 或 instance 不匹配时所有数据 RPC 失败闭合。
- ALLOW 一定携带 transaction ID；DENY 不触发后端。
- Commit/Abort 对重复调用保持幂等，且不会跨 request/instance/generation 操作事务。
- `before_effect` 的 Commit 失败不会触达后端；`after_effect` 的后端失败会触发 Abort。
- 使用 TLS/mTLS 部署，或明确记录受保护本机环境中的 insecure 例外。
- 运行对应单元测试，并用真实插件进程、真实 Sidecar 地址和 `TestSAGERuntimePluginAdapterEndToEnd` 同类用例完成跨进程 E2E。

## 10. 当前不在 v1 范围内的能力

　　当前不支持连续健康检查、自动故障切换、插件 DAG/串并行拓扑、多个权威事务插件的结果合并、任意 TCP Stream 的操作解析、跨插件原子事务，或将插件 RPC/事务对象复制进 Raft。后续扩展必须先定义失败、排序、补偿和状态所有权，不能用配置堆叠替代语义设计。
