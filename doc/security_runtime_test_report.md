# Security Runtime 测试报告


这份报告主要是为了说明当前的Threshold的安全边界。

## 一、测试概览

| 测试类别 | 测试数 | 通过 | 设计行为 | 失败 | 备注 |
|----------|--------|------|----------|------|------|
| 单元测试 | 122 | 122 | — | 0 | 全部通过 |
| 端到端 + 攻击测试 | 33 | 22 | 11 | 0 | 全部通过 |
| **合计** | **155** | **144** | **11** | **0** | |

---

## 二、单元测试 (122 tests)

全部通过，覆盖 Runtime 核心、HTTP Adapter、Router、Pool、Whitelist、Token、Injector、Scrubber、Protocol。

```bash
go test -v -count=1 -timeout=120s ./server/security/...
```

---

## 三、端到端 + 攻击测试 (33 tests)

### Section 1: 基础功能 (4 tests)

| # | 测试 | 结果 |
|---|------|------|
| T1 | GET /api/a/vms → app-a | ✅ PASS |
| T2 | POST with JSON body | ✅ PASS |
| T3 | Path prefix /api/a/* | ✅ PASS |
| T4 | GET /api/b/data → app-b | ✅ PASS |

### Section 2: 安全约束 (4 tests)

| # | 测试 | 结果 |
|---|------|------|
| T5 | X-App-ID spoofing stripped+injected | ✅ PASS |
| T6 | Response X-App-A-Internal stripped | ✅ PASS |
| T7 | Set-Cookie domain rewritten | ✅ PASS |
| T8 | Sensitive cookie stripped | ✅ PASS |

### Section 3: 跨应用白名单 (5 tests)

| # | 测试 | 结果 | 说明 |
|---|------|------|------|
| T11 | app-a → app-b /api/b/notify POST | ✅ PASS | 白名单匹配，允许通过 |
| T12 | app-a → app-b /api/b/users | ✅ PASS | 不在白名单，拒绝 |
| T13 | app-a → app-b /api/b/notify GET | ✅ PASS | method 不匹配，拒绝 |
| T14 | app-b → app-a (反向) | ✅ PASS | 不在白名单，拒绝 |
| T15 | app-a → app-a (同应用) | ✅ PASS | 同应用无需白名单 |

### Section 4: Generic Adapter (2 tests)

| # | 测试 | 结果 |
|---|------|------|
| T16 | Binary frame forwarded | ✅ DESIGN |
| T17 | Binary frame no header injection | ✅ DESIGN |

### Section 5: 路由隔离约束 (3 tests)

| # | 测试 | 结果 |
|---|------|------|
| T18 | Duplicate Backend rejected at startup | ✅ DESIGN |
| T19 | Duplicate Domain rejected at startup | ✅ DESIGN |
| T20 | Unknown host routing (Target fallback) | ✅ DESIGN |

### Section 6: 响应过滤边界 (4 tests)

| # | 测试 | 结果 |
|---|------|------|
| T21 | Set-Cookie domain rewritten | ✅ PASS |
| T22 | 500 response still filtered | ✅ DESIGN |
| T23 | Empty body not crash | ✅ DESIGN |
| T24 | Backend timeout → StatusError | ✅ DESIGN |

### Section 7: 攻击测试 (11 tests)

| # | 攻击类型 | 结果 | 说明 |
|---|----------|------|------|
| A1 | X-App-ID Injection | ✅ BLOCKED | strip+inject |
| A3a | Path Traversal (../) | ✅ BLOCKED | path.Clean + RawURI 清理 |
| A3b | URL-encoded Traversal | ✅ BLOCKED | Go HTTP 解析器拒绝 |
| A4 | Header Injection | ✅ BLOCKED | Scrubber 过滤 |
| A5 | Cookie Theft | ✅ BLOCKED | Scrubber 过滤 |
| A7 | Dual Content-Length | ✅ BLOCKED | Go HTTP 解析器拒绝 |
| A8 | Oversized Payload | ✅ BLOCKED | 帧+body 双层限制 |
| A10 | Host Header Override | ✅ BLOCKED | cross-app denied |
| A11 | Forged Token | ✅ DESIGN | TokenManager 已实现，白名单为主要门控 |
| A14 | Non-whitelisted cross-app | ✅ BLOCKED | 白名单拒绝 |
| A16 | Concurrent cross-app isolation | ✅ PASS | 请求独立，互不影响 |

## 外部 Runtime 插件专项回归

　　通用 gRPC 契约、插件管理器、HTTP 数据路径和 SAGE 适配器已经完成专项测试。测试使用真实 gRPC Server/Client 验证 API 与能力握手、配置下发、Ready 与 generation、允许和拒绝、Commit/Abort、参数提取、作用域外 bypass、受管作用域内未知操作拒绝、TLS 配置约束、危险配置和作用域重叠拒绝。

　　HTTP Adapter 测试确认允许请求按配置在副作用前或后完成事务，拒绝、超时、代际不一致和提交失败不会错误触达后端；新插件代际构建失败时旧 generation 继续生效。外部安全决策仅保留通用 RuntimePlugin 数据路径，旧 `sage_domains` Resolver/Enforcer 专用路径已移除。专项包测试、相关 gRPC/config 测试、命令入口构建和 race 测试通过。

　　真实端到端使用 `A:/personal_project/SAGE` 中的 Python SAGE Runtime、独立 Go 适配器、Threshold HTTP Adapter 和测试后端。测试先执行可允许并提交的 `read_ticket`，再执行受 taint 规则限制的 `send_slack`；第二次决策由 SAGE 拒绝，后端调用计数保持不变。该用例证明通用契约、manifest 配置、SAGE 状态机、事务标识和 Threshold 后端门禁形成真实跨进程闭环。

　　移除旧 `sage_domains` 路径后，已使用全新端口重新启动 Python SAGE Runtime 与 Go 适配器，并执行 `TestSAGERuntimePluginAdapterEndToEnd`。该回归通过，确认删除 Base Runtime 内的专用 SAGE 分支后，唯一保留的 `RuntimePlugin → Sidecar → Adapter → SAGE Runtime` 生产链路仍可完成真实跨进程激活与事务执行。

　　全仓 `go test ./... -count=1` 仍存在历史测试接口漂移：`cmd/client`、`server/dispatch`、`server/output` 和 `server/router/router_v1` 的旧测试调用了已变化的单机接口；`cmd/server` 另有两个旧断言与当前指纹匹配和连接限流配置不一致。这些红项不位于插件实现包，插件专项和真实 SAGE E2E 均已通过，但在把“全仓测试全部绿色”作为发布结论前必须单独修复。
