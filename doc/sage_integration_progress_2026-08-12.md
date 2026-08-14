# SAGE–Threshold 集成进度总览（2026-08-12）

本文档是下一次开发会话的恢复入口。早期段落保留了部分英文实现术语；从本轮开始，
新增说明统一使用中文。

## 2026-08-12 最终状态

今天已经完成从“注册 sidecar”到“真实双层隔离域实验”的完整主链：

```text
Threshold 一级域
→ SAGE 二级域匹配
→ 真实 Python gRPC Decide
→ Allow 后转发并 Commit
→ 失败时 Abort
→ Deny / 未建模 / 陈旧拓扑均不触达后端
```

当前已具备：

- 通用 sidecar registry；
- SAGE 域配置、校验与动作绑定；
- `CONFIGURED / READY / STALE` 生命周期；
- gRPC 域激活、版本核对和连接复用；
- HTTP 数据路径拦截；
- 管理 RPC 与 `adminctl runtime-status`；
- 一键双层隔离域实验与 JSON 报告；
- 真实 Go → Python SAGE → 模拟后端端到端测试。

一键实验结果：6/6 通过。详细报告见
`doc/SAGE双层隔离域实验报告_2026-08-12.md`。

## Agreed architecture

- Threshold Security Runtime (SR) enforces the first-level network, routing,
  identity, and application isolation boundary.
- A SAGE domain is a logical, state-sharing information-flow domain. It may
  have one or more Threshold-local bindings when all bindings reference the
  same sidecar, manifest generation, and commit mode. Its unit is a tightly
  coupled set of agents, tools, resources, and one formal state—not one agent.
- The agent is untrusted. Domain selection does not depend on an Agent-provided
  identity assertion.
- Runtime selection uses trusted SR results plus normalized HTTP facts:
  `app_id + method + path template`.
- The SAGE manifest is the only source of formal semantics: actions,
  `reads/writes/gen`, resources, labels, policies, and initial state.
- Threshold only binds a real request to a manifest-declared
  `domain_id/domain_version/agent/tool/params` tuple.
- Unknown requests outside managed scopes bypass SAGE. Unknown operations
  inside a managed scope fail closed as `UNMODELED_OPERATION`.
- If Threshold routing topology changes without a replacement SAGE-domain
  generation in the same reload, affected domains become `STALE`.
- Threshold does not automatically repair or recompile stale domains. The
  operator must update, compile, verify, and reactivate them.
- Hidden tool reads/writes and undeclared side effects are outside the current
  guarantee; model-to-implementation conformance is a deployment assumption.

## Implemented today

### SAGE runtime boundary prepared earlier

- SAGE exposed as a gRPC runtime with domain load/status, Decide, Commit, Abort.
- Shared protobuf is present under Threshold `pkg/proto`, with generated Go
  bindings.
- The SAGE caller supplies only action identity and parameters; flow metadata
  cannot be supplied by the caller.

### Threshold sidecar registry

- Added generic `sidecar_pipeline` configuration and validation.
- Added ordered sidecar metadata: name, type, endpoint, stage, timeout,
  enabled, and fail-closed mode.
- SR supports startup registration, immutable snapshots, and atomic reload.
- Server startup logs registered sidecars.
- SAGE is registered as a generic transactional gRPC sidecar at
  `127.0.0.1:50061`; it is not hard-coded into the generic sidecar package.

### SAGE second-level domain resolver

- Added `server/security/sagedomain/resolver.go`.
- Added `sage_domains` YAML parsing through both Threshold config layers.
- Validates that each enabled domain references:
  - a configured Threshold app;
  - an enabled, registered sidecar;
  - a manifest and exact domain version;
  - at least one declared invocation binding.
- Supports exact method matching and path templates with named whole-segment
  parameters such as `/tickets/{ticket_id}/notify`.
- Rejects arbitrary wildcards, regular expressions, query-based selection,
  duplicate domain IDs, overlapping domain scopes, and duplicate action route
  shapes.
- Extracts action parameters from:
  - named path parameters;
  - scalar JSON body fields;
  - configuration literals.
- Does not accept or construct `reads/writes/gen`.
- Implements results `BYPASS`, `MATCHED`, `UNMODELED_OPERATION`, and
  `DOMAIN_STALE`.
- Implements domain states `ACTIVE` and `STALE`.
- SR exposes domain snapshots and request-to-action resolution for integration
  and admin testing.
- A topology-only SR reload marks affected domains stale. An atomic reload that
  includes the replacement SAGE-domain version installs it as active.
- Server startup logs loaded SAGE domain bindings.

## Tests completed

- Resolver correctly maps method/path/body into a declared action.
- Requests outside all managed scopes bypass.
- Unknown operations inside a managed scope are classified as unmodeled.
- A stale domain fails closed at resolution.
- Overlapping scopes are rejected.
- Unregistered sidecar references are rejected.
- YAML decoding covers sidecar and SAGE-domain configuration.
- Sidecar registration and hot reload remain atomic.
- Topology-only reload makes the affected SAGE domain stale.
- Atomic topology + SAGE-domain reload activates the new generation.
- Existing Security Runtime, config, and protobuf package tests pass.

Commands verified successfully:

```text
go test ./server/security/... ./pkg/config/... ./pkg/proto/...
```

The broader repository regression was also attempted. Packages directly or
transitively relevant to this integration—including `server/grpc`,
`server/node`, `server/tcp_listener`, `pkg/config`, `pkg/proto`, and every
`server/security` package—passed. A repository-wide green result is currently
blocked by pre-existing stale tests unrelated to SAGE:

- `cmd/client/main_test.go` uses old `NewWAL`, `NewTree`, and `NewHandler`
  signatures;
- `server/dispatch/dispatch_test.go` uses old manager/enqueue signatures;
- `server/output/output_test.go` references removed output-buffer methods;
- `server/router/router_v1/router_test.go` implements the old dispatcher
  interface.

These failures were not introduced or modified during this integration round.

## Deliberately not implemented yet

- ~~`HTTPAdapter.Handle` does not invoke the SAGE resolver or gRPC client.~~
  已于本轮完成。
- ~~Threshold does not load/activate the manifest in SAGE.~~ 已完成启动/重载激活，
  并严格核对域 ID、版本与 VERIFIED 状态。
- 已实现 gRPC 超时与 fail-closed；尚未实现自动重试和 circuit breaker。
- 已接入后端成功后的 Commit 与失败后的 Abort；尚不提供跨任意后端和 SAGE 的
  分布式原子性。
- No admin API currently exposes SAGE domain state.
- No automatic application-internal topology discovery or tool implementation
  conformance checking.

## Recommended next step

上述完整 HTTP 路径已完成，并通过真实 Python SAGE Runtime 端到端测试。下一步
是补管理面状态、幂等终结协议，并整理可一键复现的论文实验包。详细记录见
`doc/SAGE数据路径接入记录_2026-08-12.md`。
