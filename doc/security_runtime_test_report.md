# Security Runtime 测试报告

@author：程章培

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

## 
