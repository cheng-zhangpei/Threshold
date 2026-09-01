# Security Runtime 设计文档


[toc]

> **Mode3 Stream V1 边界（2026-08-09）**：本文现有 `Runtime.Process(RawPayload)`、HTTP Adapter、Generic Adapter 和按帧收集协议消息的设计属于 Legacy RoundTrip 数据面。Mode3 Stream V1 中，帧只是任意字节块，不能直接封装成一条 HTTP/Redis 请求。新数据面先在目标 Dial 前生成不可变、fail-closed 的连接级 `RoutePlan`；Generic TCP 只做连接级策略，HTTP/Redis/MySQL 必须分别使用真正的流式协议解析器。权威传输语义和迁移方案见 [Threshold Mode3：单机流式隧道设计基线](./Threshold%20Mode3.md)。在流式 Adapter 完成前，本文后续涉及“每帧即请求”的内容不得用于 Stream V1 实现。

## 一、需求分析

### 1.1 背景

随着这个项目的深入其实可以发现，Threshold的定位是所有的应用之间（或者说不同scope）的垫片，以Threshold为垫片串联起后端组件以及客户端，所以我们一定需要一个高可用，高容灾，高安全的组件，否则一旦垫片宕机，应用之间，应用和客户之间会全部断联从而造成非常严重的生产事故。下面这篇文档我先从最新安全性需求入手去fix之前项目中没考虑到的点（当前暂时没有容灾与高可用的需求，但需要在架构上做冗余）。后续有条件必须要做多轮的code review， 如果工作量太大，需要用一个专门恶意视角大模型来做代码分析。

Threshold 安全代理当前的工作流程是：客户端 `.so` 劫持系统调用 → TLS 通道到网关 → 指纹匹配 → 决策引擎 → 原始转发到后端。

具体来说，原始转发存在以下安全隐患：

1. **路由无隔离**：所有请求都按握手包中的 Target 地址直连后端，没有基于域名/路径的应用级路由。攻击者一旦通过认证，可以访问任意后端。
2. **身份无边界**：转发时不携带应用身份标识，后端无法判断请求来自哪个应用上下文。跨应用调用没有权限控制。
3. **数据无过滤**：请求/响应原样转发，应用 A 的私有 Cookie、内部 Header 会随请求泄漏到应用 B。

后面做的隔离，本质上就是尝试通过垫片，去构建一个个网络上的隔离域。

### 1.2 需求清单

| 编号 | 需求 | 安全目标 |
|------|------|----------|
| R1 | 域名/URI 路由切分隔离 | 按应用维度切分流量，A 的请求不到 B |
| R2 | 网络层 IP 隔离 | 子网隔离 + 双网卡，阻断横向渗透 |
| R3 | 转发网关注入 X-App-ID | 后端可校验请求归属，防身份伪造 |
| R4 | 跨应用白名单 + Token | 精细化跨应用调用权限，带时效控制，这是隔离域之间的通路 |
| R5 | 请求/响应字段过滤 | 敏感 Header/Cookie 不跨应用泄漏 |
| R6 | Cookie 域隔离 | 不同应用独立 Cookie 域，防会话劫持 |



## 二、架构设计

我们不改变任何原来的设计，在TLS握手、指纹校验确认是可信设备之后，设计一个security runtime，这个runtime的核心作用是将TCP帧收集起来封装为http或者其他应用层协议，分析协议的安全性。为了让应用之间相互隔离，我们以app（应用）为粒度重新设计了连接池架构，我们后续称一个app标签绑定的程序为一个scope（类似于k8s的label sector）。

一个scope内的地址可以是一个subnet、可以是一个ip通配符、可以是一个域名通配符。我们可以较为自由的管理scope内的地址，下面详细展开架构设计过程。

### 2.1  Runtime

选择独立 Runtime 层的原因：

1. **位置正确**：Runtime 位于认证通过之后、转发之前，是执行安全策略的天然位置。TLS 握手、指纹匹配在它之前完成，确保只有合法设备才能进入 Runtime。

2. **协议感知**：原始转发不解析应用层协议。Runtime 需要解析 HTTP（提取 Host/Path/Header）才能做路由和过滤。但非 HTTP 协议（Redis、MySQL）不需要这些检查。Runtime 内部通过协议检测自动选择 HTTP Adapter 或 Generic Adapter。

3. **并发模型**：路由解析、白名单校验、字段过滤三件事的输入输出有依赖关系（白名单和过滤需要路由产出的 AppID），但白名单和过滤本身互不依赖，可以并行。Runtime 的两阶段设计（先路由，再 fan-out）天然支持这种并发。

4. **独立可测**：每个模块（Router、Whitelist、Scrubber、Injector）通过接口交互。

### 2.2 整体架构

```
客户端应用
  │ socket connect()
  ▼
libthreshold.so (LD_PRELOAD)
  │ 劫持 connect/read/write/send/recv/close
  │ 建立 TLS 通道，发送握手包 (UUID + Target)
  ▼
Threshold Server
  ├─ TLS 握手 + mTLS 认证
  ├─ 握手包解析 + 设备指纹匹配
  ├─ 限流检查
  │
  ▼
Security Runtime ──────────────────────────────
  │                                             │
  │  ┌─────────────┐                             │
  │  │ Protocol     │ HTTP?                      │
  │  │ Detect       │──────┐                     │
  │  └─────────────┘      ▼                     │
  │              ┌──────────────────┐            │
  │              │ HTTP Adapter     │            │
  │              │                  │            │
  │              │ Phase 1: Route   │ (同步)     │
  │              │   ResolveByTarget│            │
  │              │   Resolve(host,path)          │
  │              │                  │            │
  │              │ Phase 2: fan-out │ (并行)     │
  │              │   ├─ Whitelist   │            │
  │              │   └─ Scrub+Inject│            │
  │              │                  │            │
  │              │ Phase 3: Forward │            │
  │              │ Phase 4: ScrubResp│           │
  │              └──────────────────┘            │
  │                                              │
  │  ┌──────────────────┐                        │
  │  │ Generic Adapter  │ 非 HTTP                 │
  │  │ ResolveByTarget  │                        │
  │  │ 原样转发          │                        │
  │  └──────────────────┘                        │
  └──────────────────────────────────────────────┘
  │
  ▼
后端应用集群 (app-a / app-b)
```

---

## 三、详细设计

### 3.1 R1: 域名/URI 路由切分隔离

#### 3.1.1 数据模型

**文件**: `server/security/upstream/router.go`

```go
type AppConfig struct {
    ID       string   `yaml:"id"`       // 应用标识: app-a
    Domains  []string `yaml:"domains"`  // 域名列表: ["app-a.xxx.com", "*.app-a.svc.local"]
    Paths    []string `yaml:"paths"`    // 路径前缀: ["/api/a/*"]
    Backends []string `yaml:"backends"` // 后端地址: ["10.0.1.10:8080", "10.0.1.11:8080"]
    Subnet   string   `yaml:"subnet"`   // 子网 CIDR: 10.0.1.0/24
    LBPolicy string   `yaml:"lb_policy"` // 负载均衡: round_robin
}
```

配置示例:
```yaml
upstream:
  apps:
    - id: "app-a"
      domains: ["app-a.xxx.com"]
      paths: ["/api/a/*"]
      backends: ["10.0.1.10:8080", "10.0.1.11:8080"]
      subnet: "10.0.1.0/24"
      lb_policy: "round_robin"
    - id: "app-b"
      domains: ["*.app-b.svc.cluster.local"]
      paths: ["/api/b/*"]
      backends: ["10.0.2.10:8080"]
      subnet: "10.0.2.0/24"
```

#### 3.1.2 路由解析逻辑

**HTTP 协议路由** (`Router.Resolve`)：

匹配优先级：域名精确匹配 > 域名通配符匹配 > 路径前缀匹配

```go
func (r *Router) Resolve(host, path string) (*AppConfig, error) {
    // 1. 域名精确匹配: app-a.xxx.com == app-a.xxx.com
    for _, app := range r.apps {
        for _, domain := range app.Domains {
            if !isWildcard(domain) && domain == host {
                return &app, nil
            }
        }
    }
    // 2. 域名通配符匹配: web-0.app-a.svc.local ~ *.app-a.svc.local
    for _, app := range r.apps {
        for _, domain := range app.Domains {
            if matchWildcardDomain(host, domain) {
                return &app, nil
            }
        }
    }
    // 3. 路径前缀匹配: /api/a/vms ~ /api/a/*
    for _, app := range r.apps {
        for _, p := range app.Paths {
            if matchPath(path, p) {
                return &app, nil
            }
        }
    }
    return nil, fmt.Errorf("no upstream for host=%s path=%s", host, path)
}
```

**Target 优先路由**（A10 防御）：

在 HTTP Adapter 中，路由优先使用握手包中的 Target 地址（可信，来自 TLS 层验证过的设备），Host header 仅作 fallback：

```go
var app *upstream.AppConfig
if req.Target != "" {
    app, err = a.router.ResolveByTarget(req.Target)  // 优先
}
if app == nil {
    app, err = a.router.Resolve(parsed.Host, parsed.Path)  // 备选
}
```

`ResolveByTarget` 的匹配优先级：Backend 精确匹配 > Subnet CIDR 匹配。

#### 3.1.3 路径规范化（A3a 防御）

在 `parseHTTP()` 中对路径做 `path.Clean()` 规范化，消除 `../` 等路径遍历字符。规范化在路由匹配之前执行，同时 `RawURI` 也用清理后的路径重建，确保转发到后端的请求不含 `../`：

```go
cleanPath := path.Clean(req.URL.Path)  // /api/a/../../../etc/passwd → /etc/passwd
cleanURI := cleanPath
if req.URL.RawQuery != "" {
    cleanURI = cleanPath + "?" + req.URL.RawQuery  // 保留 query string
}
```

#### 3.1.4 隔离约束校验

`ValidateConfig` 在启动时校验:

- 不同 App 的 Backend 地址不能交叉（A 的 backend 不能出现在 B 中）
- 不同 App 的 Domain 不能重复（大小写不敏感）
- 每个 App 必须有至少一个 Backend 和至少一个路由条件（Domain 或 Path）

冲突则拒绝启动。

#### 3.1.5 非 HTTP 协议路由

`Router.ResolveByTarget(target)` 用于 Generic Adapter:

1. Backend 精确匹配: `10.0.1.10:8080 == 10.0.1.10:8080`
2. Subnet CIDR 匹配: `10.0.1.99:9999` in `10.0.1.0/24`

未匹配则拒绝转发。

#### 3.1.6 连接池按 App 隔离

`PoolManager` 为每个 App 维护独立的 `ClusterPool`，每个 `ClusterPool` 包含:

- 独立的 `Pool`（连接池）
- 独立的 `RoundRobinSelector`（轮询选择后端）
- 可选的 `LocalAddr`（绑定网卡，双网卡场景）

App A 的连接池和 App B 的连接池完全独立，不存在交叉。

---

### 3.2 R2: 网络层 IP 隔离

这是基础设施层面的配置，不在网关代码中实现。

**网关侧的支持**:

- `PoolManager` 支持 `LocalAddr` 配置，可以绑定特定网卡
- 连接池按 App 隔离，不同 App 的连接走不同的后端地址池
- `net.Dial` 时 OS 路由表自动选择出口网卡

---

### 3.3 R3: 转发网关注入 X-App-ID

#### 3.3.1 安全策略

**文件**: `server/security/identity/injector.go`

核心策略——**永远 strip + 永远注入**，不可配置关闭：

```go
func (in *Injector) Inject(headers map[string]string, appID string) map[string]string {
    result := make(map[string]string, len(headers)+1)
    for k, v := range headers {
        if strings.EqualFold(k, in.cfg.Header) { continue }  // 大小写不敏感丢弃伪造 Header
        result[k] = v
    }
    if appID != "" {
        result[in.cfg.Header] = appID  // 永远注入网关确定的值
    }
    return result
}
```

#### 3.3.2 防伪造机制

- 客户端传入的 `X-App-ID` 被无条件丢弃，不读取、不校验、不传递
- 注入的值来自路由解析结果（`app.ID`），不受客户端控制
- 即使攻击者注入 `X-App-ID: app-b`，网关也会替换为路由结果 `app-a`

---

### 3.4 R4: 跨应用白名单 + Token

#### 3.4.1 白名单匹配

**文件**: `server/security/authz/whitelist.go`

```go
type CrossAppRule struct {
    From     string   `yaml:"from"`      // 源 app: app-a
    To       string   `yaml:"to"`        // 目标 app: app-b
    Paths    []string `yaml:"paths"`     // 允许的路径: ["/api/b/notify"]
    Method   string   `yaml:"method"`    // 允许的方法: POST
    TokenTTL string   `yaml:"token_ttl"` // Token 有效期: 5m
}
```

匹配逻辑:
- `from` 和 `to` 必须精确匹配
- `method` 为空时匹配任何方法
- `paths` 支持前缀通配 `/api/b/*`
- 默认策略 `deny`：没有匹配的规则则拒绝

#### 3.4.2 白名单校验的位置

白名单校验在路由解析之后执行，使用路由解析产出的 `appID` 作为 `to`：

```go
// Phase 1: 路由解析（同步）
app, err := a.router.Resolve(parsed.Host, parsed.Path)
appID := app.ID

// Phase 2: 白名单 + 字段过滤（并行）
allowed, _ := a.whitelist.Check(req.DeviceUUID, appID, parsed.Path, parsed.Method)
```

#### 3.4.3 Token 签发/校验

**文件**: `server/security/authz/token.go`

HMAC-SHA256 签名的跨应用 Token:
- 格式: `hex(json_payload).hmac_signature`
- Claims 包含: from, to, path, method, issued_at, expires_at
- 校验: 签名验证 + 过期检查 + from/to/path/method 匹配

```go
func (tm *TokenManager) Validate(token, from, to, path, method string) (bool, error) {
    // 1. 拆分 payload 和 signature
    // 2. HMAC-SHA256 验签
    // 3. 检查 expires_at
    // 4. 检查 from/to 匹配
    // 5. 检查 path/method 匹配（空值跳过）
}
```

---

### 3.5 R5: 请求/响应字段过滤

#### 3.5.1 请求侧过滤

**文件**: `server/security/filter/scrubber.go`

`ScrubRequest(headers, appID)` 执行:
1. 删除配置中的敏感 headers（大小写不敏感匹配）
2. 从 Cookie header 中删除指定的敏感 cookies
3. 所有 cookies 被删除时移除整个 Cookie header
4. 返回新 map，不修改原始 headers

```yaml
field_filter:
  - app: "app-a"
    strip_headers: ["X-App-A-Internal", "X-App-A-Debug"]
    strip_cookies: ["app_a_session"]
```

#### 3.5.2 响应侧过滤

`ScrubResponse(respHeaders, appID)` 执行:
1. 删除配置中的敏感 headers
2. 改写 Set-Cookie 的 Domain 属性（见 R6）
3. 返回 scrubbed headers，用于重建完整 HTTP 响应

```go
scrubbedRespHeaders := a.scrubber.ScrubResponse(respHeaders, appID)
fullResp := encodeHTTPResponse(resp, scrubbedRespHeaders, respBody)
```

#### 3.5.3 完整 HTTP 响应重建

`encodeHTTPResponse` 从原始响应中提取 status line，用 scrubbed headers 替换原始 headers，重建完整响应返回给客户端：

```
原始: HTTP/1.1 200 OK\r\nX-App-A-Internal: secret\r\nSet-Cookie: ...\r\n\r\nbody
重建: HTTP/1.1 200 OK\r\nSet-Cookie: ...; Domain=.app-a.xxx.com\r\nContent-Length: N\r\n\r\nbody
```

---

### 3.6 R6: Cookie 域隔离

#### 3.6.1 Set-Cookie Domain 改写

在 `ScrubResponse` 中改写 Set-Cookie 的 Domain 属性:

```go
func rewriteCookieDomain(setCookie, newDomain string) string {
    // 已有 Domain → 替换
    // 没有 Domain → 追加
    // 大小写不敏感匹配
}
```

配置:
```yaml
field_filter:
  - app: "app-a"
    cookie_domain: ".app-a.xxx.com"
  - app: "app-b"
    cookie_domain: ".app-b.xxx.com"
```

#### 3.6.2 会话隔离保证

- 网关不维护任何 Session 存储
- 所有会话状态由后端应用各自管理
- 网关只做 Cookie 域隔离和敏感 Cookie 过滤
- 不同应用的 Cookie 域完全独立，前端无法跨域携带凭证

---

### 3.7 Runtime 编排

#### 3.7.1 协议检测

**文件**: `server/security/protocol.go`

检查 Payload 前缀是否为 HTTP 方法:
```go
func DetectProtocol(payload []byte) Protocol {
    httpMethods := [][]byte{
        []byte("GET "), []byte("POST "), []byte("PUT "),
        []byte("DELETE "), []byte("HEAD "), []byte("OPTIONS "),
        []byte("PATCH "), []byte("CONNECT "), []byte("TRACE "),
    }
    for _, method := range httpMethods {
        if bytes.HasPrefix(payload, method) { return ProtocolHTTP }
    }
    return ProtocolUnknown
}
```

#### 3.7.2 HTTP Adapter 处理流程

我们要最大化降低串行处理的延迟，最好的办法就是将白名单、数据校验拆成并行的线程最后走一个reduce就好了。

```
Parse HTTP → path.Clean 规范化
  │
  ▼ Phase 1: 路由解析（同步）
  ResolveByTarget(target)  ← 优先，可信
  Resolve(host, path)      ← 备选
  │
  ▼ Phase 2: fan-out（并行）
  ├─ Whitelist.Check(devUUID, appID, path, method)
  └─ Scrubber.ScrubRequest(headers, appID)
  │
  ▼ reduce
  Injector.Inject(scrubbedHeaders, appID)
  │
  ▼ Phase 3: 转发
  encodeHTTP → PoolManager.Get(appID) → conn.Write → conn.CloseWrite
  │
  ▼ Phase 4: 响应过滤
  splitHTTPResponse → Scrubber.ScrubResponse → encodeHTTPResponse
```

#### 3.7.3 Generic Adapter 处理流程

```
ResolveByTarget(target)  ← 按握手包中的目标地址匹配
  │
  ▼
PoolManager.Get(appID) → conn.Write(rawPayload) → conn.CloseWrite
  │
  ▼
conn.ReadAll → conn.Close → return rawResponse
```

不做 Payload 解析、不做字段过滤、不做 Header 注入。非 HTTP 协议的安全靠设备认证（mTLS + 指纹）和网络隔离（子网 + 防火墙）保证。

连接不复用（每次新建），原因：非 HTTP 协议的服务端在发送完整响应后可能关闭连接或进入新状态，无法安全判断响应边界。

#### 3.7.4 Body 大小限制

`parseHTTP` 中限制 HTTP body 最大 1MB:

```go
body, err := io.ReadAll(io.LimitReader(req.Body, maxBodySize+1))
if len(body) > maxBodySize {
    return nil, fmt.Errorf("request body too large")
}
```

帧协议层的 1MB 限制保护帧格式，HTTP body 层的 1MB 限制保护应用逻辑。两层限制互补。

#### 3.7.5 统一热加载

Runtime 不再依次原地修改各子模块。`defaultRuntime.Reload(cfg)` 先把部分更新合并到当前配置的深拷贝中，再完整构建并校验 Router、PoolManager、Whitelist、Scrubber、Injector、TokenManager 和 Adapter。只有全部成功才在同一写锁内发布新代际；任何一步失败都关闭临时资源并保留完整旧代际。

请求在读锁内使用一个完整代际，因此不会观察到“新 Router + 旧 Authz”之类的混合状态。切换完成后旧连接池统一关闭；Runtime 关闭后 Process、PlanStream 和 Reload 全部 fail-closed。

#### 3.7.6 Stream V1 连接级 RoutePlan

Stream V1 的 Chunk 不是应用请求，不能逐帧调用 Legacy Adapter。Listener 在目标 Dial 前调用：

```go
PlanStream(StreamRequest{ConnID, DeviceUUID, Target})
    -> StreamPlan{Target, AppID}
```

当前实现按已验证的 upstream backend/subnet 解析 Target；未知目标拒绝，从而避免认证设备把 Mode3 当成开放代理。`StreamPlan` 的值在会话建立时复制并固定，后续 Runtime Reload 不改变存量连接。

当前 Stream V1 只承诺连接级目标隔离，不宣称已经提供 HTTP Header/Cookie 或 Redis 命令级检查。原有 HTTP 身份注入、白名单和字段过滤保留在显式 Legacy 模式；Stream L7 能力必须建立在真正的增量协议解析器上。

---

## 四、配置结构

```yaml
security_runtime:
  enabled: true

  upstream:
    apps:
      - id: "app-a"
        domains: ["app-a.xxx.com"]
        paths: ["/api/a/*"]
        backends: ["10.0.1.10:8080", "10.0.1.11:8080"]
        subnet: "10.0.1.0/24"
        lb_policy: "round_robin"
        pool:
          max_per_host: 20
          min_idle: 5
          local_addr: "10.0.1.1:0"  # 绑定网卡

  identity:
    header: "X-App-ID"

  cross_app:
    default_policy: "deny"
    whitelist:
      - from: "app-a"
        to: "app-b"
        paths: ["/api/b/notify"]
        method: "POST"
        token_ttl: "5m"

  field_filter:
    - app: "app-a"
      strip_headers: ["X-App-A-Internal", "X-App-A-Debug"]
      strip_cookies: ["app_a_session"]
      cookie_domain: ".app-a.xxx.com"
```

---

## 五、目录结构

```
server/security/
├── runtime.go              ← Runtime 接口 + defaultRuntime 编排 + Reload
├── protocol.go             ← 协议检测（HTTP / 非 HTTP）
├── config.go               ← 配置结构汇总
├── adapter_http.go         ← HTTP Adapter（路由 + fan-out + 转发 + 响应过滤）
├── adapter_generic.go      ← Generic Adapter（原样转发，不复用连接）
├── upstream/
│   ├── router.go           ← 域名/路径/Target 路由 + 配置校验
│   ├── pool.go             ← 按 backend 分组的连接池
│   └── pool_manager.go     ← 按 App 隔离的池管理器 + RoundRobin
├── authz/
│   ├── whitelist.go        ← 跨应用白名单匹配
│   └── token.go            ← HMAC-SHA256 Token 签发/校验
├── identity/
│   └── injector.go         ← X-App-ID 注入 + 防伪造
└── filter/
    └── scrubber.go         ← 字段过滤 + Cookie 域隔离 + Set-Cookie 改写
```

每个文件独立可测试，不依赖其他模块的运行时状态。模块间通过接口交互，单元测试时 mock。

---

## 六、外部 Runtime 插件框架（已实现）

　　Security Runtime 现在支持由 `security_runtime.runtime_plugins` 配置启用的进程外决策插件。通用接口定义在 `pkg/proto/runtime_plugin.proto`，外部微服务必须实现 `GetInfo`、`Configure`、`GetStatus`、`Decide`、`Commit` 和 `Abort`，并声明 `threshold.runtime.plugin.v1` API 与 `transactional_decision_v1` 能力。Threshold 保留认证、指纹、可信路由、作用域选择和实际后端副作用的所有权，插件只负责事务化允许或拒绝。

　　插件管理器在 Runtime 新代际构建时先从 Sidecar Pipeline 取得部署绑定，再完成配置校验、TLS 或显式 insecure 连接、能力握手、外部配置下发和 Ready 复核。Sidecar 拥有 endpoint、TLS、timeout、stage 和 fail-closed 策略；插件拥有 kind、generation、作用域和操作映射。每个运行插件必须绑定启用的 `type: runtime_plugin`、`stage: transactional` Sidecar，不能和它冲突地声明 endpoint 或 timeout。实例标识由插件名称和 generation 共同组成；新代际全部激活后才原子替换旧 Runtime，失败时关闭临时连接并保留旧代际。受插件管理的 App/路径作用域内，未知操作、参数提取失败、超时、代际不一致、未指定决策、缺失事务标识及 Commit/Abort 失败均 fail-closed。相同 App 下的插件作用域不允许重叠。

　　当前操作级插件接入 HTTP Legacy Adapter。在完成本地应用路由、跨应用授权与字段处理后、调用后端前执行 `Decide`。`before_effect` 在后端调用前提交事务，提交失败则阻止后端；`after_effect` 在后端成功后提交，后端失败时终止事务。该模型不承诺插件状态与外部后端之间的分布式原子事务。Mode3 Stream V1 仍只执行连接级 RoutePlan，不把无协议边界的 TCP Chunk 发送给插件。

　　SAGE Runtime 通过独立的 `sage-runtime-plugin-adapter` 接入。适配器北向实现通用协议，南向调用 SAGE 原生 gRPC；manifest 由通用 `Configure` 下发，SAGE 验证通过且 domain version 与 generation 一致后才 Ready。外部安全决策只经 `runtime_plugins → sidecar` 进入 Base Security Runtime；旧 `sage_domains` 本地兼容路径已删除。完整协议、配置、安全语义、SAGE 限制、测试证据和 review 路径见 `doc/security_runtime_external_plugin.md`。

　　运维面通过 `adminctl runtime-status` 展示插件名称、所属 Sidecar、种类、端点、generation、配置 SHA-256、提交模式、作用域和 Ready。当前启动健康门禁由 `GetInfo → Configure → GetStatus` 构成；持续健康探测、熔断和可编排 Sidecar 拓扑尚未实现，不能把启动 Ready 表述为运行期高可用。日志不记录配置正文、Token、事务内部数据或完整请求体。生产插件连接应使用 TLS 或 mTLS；`insecure` 只允许在受控的本机开发环境显式配置。
