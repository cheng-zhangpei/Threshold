## 需求拆解与实现细节报告

## overview

我们的security runtime 位于我们handler的后面，也就是进行的白名单匹配之后，往后发送的时候会先进入我们的runtime。我们在保障功能性的同时尽可能保持高性能，最大程度利用并发分片和reduce之类的思想。

下面这些服务在整合的时候尽可能功能独立，我们要在runtime里面最大限度的保障并发后面reduce之后再一起发出去。
---
### 一、基于转发网关的路由隔离
#### 1.1 域名/URI 路由切分隔离
**需求原文：**
> 按域名隔离：app-a.xxx.com 转发至 A 应用集群，app-b.xxx.com 转发至 B 集群；网关配置独立上游 upstream，两组后端地址池完全分离，无交集。
>
> 按路径隔离：/api/a/* 转发 A，/api/b/* 转发 B，网关拦截跨路径非法跳转请求。
>
> 隔离规则：网关拒绝跨上游转发，A 的后端服务地址不配置在 B 的路由规则中。_**
**拆解与实现：**=
（1）数据模型。在 `server/security/upstream/` 下实现路由模块。配置结构定义 `AppConfig`，包含 `ID`（应用标识）、`Domains`（域名列表）、`Paths`（路径前缀列表）、`Backend`（后端地址，如 `10.0.1.10:8080`）。配置通过 YAML 加载，示例：

```yaml
upstream:
  apps:
    - id: "app-a"
      domains: ["app-a.xxx.com"]
      paths: ["/api/a/*"]
      backends:                       # 后端列表，支持多个
        - "10.0.1.10:8080"
        - "10.0.1.11:8080"
      subnet: "10.0.1.0/24"           # 元数据，用于文档和审计
      lb_policy: "round_robin"        # 负载均衡策略
    - id: "app-b"
      domains: ["app-b.xxx.com"]
      paths: ["/api/b/*"]
      backends:
        - "10.0.2.10:8080"
        - "10.0.2.11:8080"
      subnet: "10.0.2.0/24"
      lb_policy: "round_robin"
```
（2）路由解析逻辑。实现 `Router.Resolve(host, path)` 方法，返回匹配的 `AppConfig`。匹配优先级：域名精确匹配 > 路径前缀匹配。路径匹配规则：`/api/a/*` 匹配所有以 `/api/a/` 开头的路径。未匹配到任何 upstream 时返回错误，由上层决定拒绝转发。
（3）隔离约束。在配置校验层增加规则：不同 App 的 `Backend` 地址不能交叉（即 A 的 backend 不能出现在 B 的配置中）。在启动时校验，冲突则拒绝启动。
（4）与现有 Mode 3 流程的集成。当前 Mode 3 的握手包中包含 Target（后端地址）。路由解析有两种模式：当 Payload 被检测为 HTTP 时，使用 `Router.Resolve(host, path)` 做域名/路径路由；当 Payload 为非 HTTP 时，使用 `Router.ResolveByTarget(target)` 按握手包中的目标地址匹配。两种模式都输出 `ResolvedUpstream`（包含 AppID 和 Backend）。
（5）热加载。Router 提供 `Reload(cfg)` 方法，支持不重启服务更新路由规则。读写使用 `sync.RWMutex` 保护。（这个暂时先不做，热加载后面全部由grpc服务去进行配置，该部分后续也要加入到我们全局config的范围）
**涉及文件：** `server/security/upstream/router.go`
**与现有代码的关系：** 不修改 `handle()` 和 `secureRoute()` 中的 TLS、指纹匹配、Router、Decision Engine。仅将 `forwardWithPool` 的调用替换为 `runtime.Process()`，在 Runtime 内部调用 upstream Router。
-----

#### 1.2 网络层 IP 隔离
**需求原文：**

> 后端应用划分独立子网：A 应用网段 10.0.1.0/24，B 应用 10.0.2.0/24；防火墙/安全组禁用子网间双向互通，仅网关可同时访问两个网段。
>
> 转发网关双网卡/双网段，作为唯一桥梁，应用之间无底层网络通路，从底层阻断横向渗透。

**拆解与实现：**

（1）防火墙规则。这是基础设施层面的配置，不在安全网关代码中实现。运维人员配置防火墙规则：禁止 10.0.1.0/24 与 10.0.2.0/24 之间双向通信，仅允许网关 IP 同时访问两个网段。网关代码不需要感知防火墙的存在。
（2）网关双网段适配。网关机器配置双网卡，分别接入两个子网（eth0: 10.0.1.1/24，eth1: 10.0.2.1/24）。代码层面，`net.Dial("tcp", "10.0.1.10:8080")` 时操作系统路由表自动从 eth0 出去，`net.Dial("tcp", "10.0.2.10:8080")` 自动从 eth1 出去。连接池按 upstream 的 Backend 地址分组维护，不需要在代码中指定网卡。（要求我们的网关有配置网卡的能力，这个就是偏向底层的隔离了，不同网段的发送会绑定不同的网卡）
（3）连接池实现。在 `server/security/upstream/pool.go` 中实现。Pool 以 Backend 地址为 key 维护连接列表。`Get(backend)` 从池中取连接或新建，`Put(backend, conn)` 放回池中。连接过期时间 60 秒，最大每 host 连接数 20。连接池的 `dial` 方法使用 `net.DialTimeout`，不绑定特定网卡，由 OS 路由表自动选择出口网卡。（有连接池的设计经验这并不难，不同网段连接池独立，我们后面设计一个发送层，来进行不同连接池异步发送）
（4）配置校验。在 upstream 配置中增加 `subnet` 字段（如 `10.0.1.0/24`），用于描述该 upstream 所属的子网。此字段仅用于文档化和运维审计，不在运行时代码中做子网校验（子网隔离由防火墙保证）。

**涉及文件：** `server/security/upstream/pool.go`

**与现有代码的关系：** 新增连接池，替换原有 Mode 3 `tcplistener` 中的 `ConnPool`。原有 ConnPool 是一个简单的全局池，新池按 upstream 分组。

-----

### 二、请求转发鉴权隔离

#### 2.1 转发网关统一注入应用身份标识

**需求原文：**

> 网关转发请求时，自动写入固定请求头 X-App-ID: app-a，后端服务校验请求头，拒绝不属于自身 AppID 的流量。（这个部分全部放到发送层来做算了）
>
> 例：客户端访问 app-b，网关携带 X-App-ID: app-b，若恶意构造请求路由到 B 但携带 A 标识，直接拦截。

**拆解与实现：**

（1）注入逻辑。在 `server/security/identity/injector.go` 中实现 `Injector`。`Inject(headers, appID)` 方法接收解析后的 HTTP headers 和路由确定的 appID，返回新的 headers。新 headers 中删除客户端传入的 `X-App-ID`（如果存在），写入网关根据路由目标确定的 `X-App-ID`。不修改原 map，返回新 map。

（2）防篡改。核心原则：客户端传入的 `X-App-ID` 一律丢弃，网关自己根据路由结果写入。配置项 `strip_client_value: true`（默认开启）。即使客户端恶意构造 `X-App-ID: app-a` 去访问 app-b 的接口，网关会覆盖为 `X-App-ID: app-b`。

（3）与自定义帧的集成。这是实现的难点。Mode 3 的数据是自定义帧协议 `[Length:4字节][Payload:N字节]`。当 Payload 是 HTTP 请求时，需要：解析 HTTP 请求体，拆出 method + path + headers + body；在 headers 中注入 `X-App-ID`；将修改后的 HTTP 请求重新序列化为字符串；重新编码为帧，计算新的 Length。当 Payload 不是 HTTP 时（如 Redis、MySQL 协议），不注入 Header（这些协议没有 HTTP header 的概念），原样转发。HTTP 协议的检测方法：检查 Payload 前几个字节是否为 `GET `、`POST `、`PUT `、`DELETE `、`HEAD `、`OPTIONS `、`PATCH ` 等 HTTP 方法前缀。

（4）帧的生命周期。接收到的帧：`[Len:156]["GET /api/a/vms HTTP/1.1\r\nHost: app-a.xxx.com\r\nCookie: session=xxx\r\n\r\n"]`。注入后的新帧：`[Len:180]["GET /api/a/vms HTTP/1.1\r\nHost: app-a.xxx.com\r\nX-App-ID: app-a\r\n\r\n"]`。Length 需要重新计算。

**涉及文件：** `server/security/identity/injector.go`，`server/security/adapter_http.go`（HTTP 适配器中的帧解析和重新编码）

**与现有代码的关系：** 不修改现有帧协议定义。在 Security Runtime 的 HTTP Adapter 中增加 HTTP 解析和重新编码逻辑。

---

#### 2.2 跨应用转发白名单机制

**需求原文：**

> 若业务存在少量跨应用调用，不在网关放开全量互通，仅配置定向白名单转发规则：
>
> 仅允许指定接口跨应用调用；
>
> 转发时增加临时签名 Token，有效期短，无 Token 直接丢弃转发请求；
>
> 禁止批量转发、通配符跨应用路由。

**拆解与实现：**

（1）白名单配置。在 `server/security/authz/whitelist.go` 中实现。配置结构定义 `CrossAppRule`，包含 `From`（来源 AppID）、`To`（目标 AppID）、`Paths`（允许的路径列表）、`Method`（允许的 HTTP 方法）、`TokenTTL`（Token 有效期）。默认策略为 `deny`（拒绝所有未明确允许的跨应用调用）。配置示例：

```yaml
cross_app:
  default_policy: "deny"
  whitelist:
    - from: "app-a"
      to: "app-b"
      paths: ["/api/b/notify"]
      method: "POST"
      token_ttl: "5m"
```

（2）白名单校验。`Whitelist.Check(from, to, path, method)` 方法按 from/to/path/method 逐条匹配规则。路径匹配支持精确匹配和前缀匹配（`/api/b/*`）。不支持通配符 `*` 作为 path（禁止通配符跨应用路由是需求中的硬约束）。

（3）跨应用 Token。在 `server/security/authz/token.go` 中实现。Token 结构为 HMAC-SHA256 签名的 JSON payload，包含 `from`、`to`、`path`、`method`、`issued_at`、`expires_at`。Token 格式：`hex(payload).hex(signature)`。签发接口 `TokenManager.Issue(claims)` 生成 Token。校验接口 `TokenManager.Validate(token, from, to, path, method)` 验证签名、过期时间、字段匹配。网关提供一个内部签发端点供后端服务申请跨应用 Token（仅限白名单内的调用）。Token 的 secret 存储在配置文件中或通过环境变量注入。

（4）禁止批量转发。在 HTTP Adapter 中检测：如果一个请求的处理过程中触发了多次跨应用转发（即一个请求导致网关向另一个 App 发送了多个请求），拒绝后续的转发。实现方式：在 `ForwardRequest` 中增加 `CrossAppDepth` 计数器，跨应用时 +1，超过 1 则拒绝。

（5）校验流程。请求到达 → 路由解析确定目标 App → 检查请求来源 App 和目标 App 是否相同 → 相同则直接转发 → 不同则进入跨应用校验 → 检查白名单 → 白名单中 → 校验 Token → Token 有效 → 放行 → 其他所有情况 → 拒绝。

**涉及文件：** `server/security/authz/whitelist.go`，`server/security/authz/token.go`

**与现有代码的关系：** 完全新增模块，不修改现有代码。

---

### 三、请求数据隔离

#### 3.1 转发时请求/响应字段过滤

**需求原文：**

> 网关配置数据脱敏、字段拦截规则：
>
> A 应用的私有 Cookie、私有 Header、内部业务参数，转发至 B 应用时直接删除；
>
> 响应返回时剥离其他应用的敏感数据，避免前端通过转发接口获取其他应用数据。

**拆解与实现：**

（1）过滤规则配置。在 `server/security/filter/scrubber.go` 中实现。每个 App 配置独立的过滤规则 `AppFilterConfig`，包含 `App`（AppID）、`StripHeaders`（要删除的请求头列表）、`StripCookies`（要删除的 Cookie 名列表）。配置示例：

```yaml
field_filter:
  - app: "app-a"
    strip_headers: ["X-App-A-Internal", "X-App-A-Debug"]
    strip_cookies: ["app_a_session", "app_a_debug"]
  - app: "app-b"
    strip_headers: ["X-App-B-Internal"]
    strip_cookies: ["app_b_session"]
```

（2）请求过滤。`Scrubber.ScrubRequest(headers, appID)` 方法根据目标 AppID 查找对应的过滤规则，从 headers 中删除 `StripHeaders` 中列出的 header。对 `Cookie` header 进行特殊处理：解析 Cookie 字符串，按分号拆分为键值对，删除 `StripCookies` 中列出的 cookie name，重新拼接。返回新的 headers map，不修改原 map。

（3）响应过滤。`Scrubber.ScrubResponse(headers, appID)` 方法对响应 headers 做同样的过滤。响应 body 的字段过滤比较复杂（需要解析 JSON 等），第一版只做 header 级别的过滤，body 级别过滤作为后续增强。

（4）与帧协议的集成。请求过滤在 HTTP Adapter 中、注入 X-App-ID 之后、重新编码帧之前执行。响应过滤在收到 upstream 响应帧后、写回 .so 连接之前执行。过滤操作是纯内存操作，不涉及持久化。

**涉及文件：** `server/security/filter/scrubber.go`

**与现有代码的关系：** 完全新增模块，不修改现有代码。

---

#### 3.2 独立会话隔离

**需求原文：**

> 不同应用使用独立 Session 存储、独立 Cookie 域：
>
> AppA Cookie 域 .app-a.xxx.com，AppB .app-b.xxx.com；
>
> 转发网关不共享会话存储，无法跨应用携带登录凭证，杜绝会话劫持跨应用访问。

**拆解与实现：**

（1）Cookie 域配置。在 `AppFilterConfig` 中增加 `CookieDomain` 字段。配置示例：

```yaml
field_filter:
  - app: "app-a"
    cookie_domain: ".app-a.xxx.com"
  - app: "app-b"
    cookie_domain: ".app-b.xxx.com"
```

（2）响应 Cookie 域改写。当 upstream 返回 `Set-Cookie` 响应头时，HTTP Adapter 检查当前请求的目标 App 的 `CookieDomain` 配置。如果配置了 `cookie_domain`，将响应中的 `Set-Cookie` 的 `Domain` 值替换为目标 App 的域名。确保浏览器将 Cookie 存储在正确的域下，不会跨应用携带。

（3）请求 Cookie 隔离。在请求过滤阶段（3.1 的 Scrubber），删除不属于目标 App 的 Cookie。配置中 `strip_headers` 和 `strip_cookies` 已经覆盖了这个能力。例如：请求从 app-a 转发到 app-b 时，删除 `app_a_session` 和 `app_a_debug` 这两个 Cookie，只保留通用 Cookie。

（4）网关不共享会话。网关本身不维护任何 Session 存储。所有会话状态由后端应用各自管理。网关只做 Cookie 的域隔离和敏感 Cookie 的过滤，不做 Session 验证。

**涉及文件：** `server/security/filter/scrubber.go`（增加 CookieDomain 和 Set-Cookie 改写逻辑）

**与现有代码的关系：** 在 3.1 的 Scrubber 基础上增量增加 Set-Cookie 改写逻辑。

---

### 四、整体集成

#### 4.1 Security Runtime 编排

这里全串行实现性能我感觉肯定一般般后面有空再优化吧。

**实现细节：**

（1）Runtime 接口。定义 `Runtime` 接口，仅一个方法 `Process(req *ForwardRequest) *ForwardResponse`。默认实现 `defaultRuntime` 内部维护协议检测和 Adapter 列表。

（2）协议检测。`DetectProtocol(payload)` 检查 Payload 前缀判断协议类型。检测为 HTTP 的进入 HTTP Adapter，检测为非 HTTP 的进入 Generic Adapter。

（3）HTTP Adapter 处理流程（并发 fan-out + reduce）：

```
Parse HTTP → fan-out:
  goroutine 1: upstream.Router.Resolve(host, path)
  goroutine 2: authz.Whitelist.Check(from, to, path, method)
  goroutine 3: filter.Scrubber.ScrubRequest(headers, appID)
→ reduce: 合并三个结果
→ identity.Injector.Inject(headers, appID)
→ 序列化为新帧
→ 发到 upstream pool
→ 收到响应帧
→ filter.Scrubber.ScrubResponse(respHeaders, appID)
→ 写回 .so 连接
```

fan-out 的三个步骤互不依赖：路由解析只看 host + path，白名单校验只看 from + to + path + method，字段过滤只看 headers + appID。可以并发执行。reduce 阶段合并三个结果，组装最终的 HTTP 请求，重新编码为帧。

（4）Generic Adapter 处理流程（单步同步）：

```
upstream.Router.ResolveByTarget(target)
→ 从 pool.Get(backend) 获取连接
→ 原样转发帧
→ 收到响应帧
→ 原样返回
```

不做 Payload 解析，不做字段过滤，不做 Header 注入。非 HTTP 协议的安全靠设备认证（mTLS + 指纹）和网络隔离（子网 + 防火墙）保证。

（5）与现有 handle() 的集成点。在 `server/tcp_listener/listener.go` 的 `secureRoute` 方法中，将原有的 `l.forwardWithPool(conn, target, reqData)` 调用替换为 `l.runtime.Process(req)`。handle()、TLS 握手、指纹匹配、Router、Decision Engine 全部不动。

**涉及文件：** `server/security/runtime.go`，`server/security/protocol.go`，`server/security/adapter_http.go`，`server/security/adapter_generic.go`，`server/tcp_listener/listener.go`（仅修改一处调用）

---

#### 4.2 配置结构汇总

```yaml
# server.yaml 中新增 security_runtime 配置段
security_runtime:
  enabled: true

  upstream:
    apps:
      - id: "app-a"
        domains: ["app-a.xxx.com"]
        paths: ["/api/a/*"]
        backend: "10.0.1.10:8080"
        subnet: "10.0.1.0/24"
      - id: "app-b"
        domains: ["app-b.xxx.com"]
        paths: ["/api/b/*"]
        backend: "10.0.2.10:8080"
        subnet: "10.0.2.0/24"

  identity:
    header: "X-App-ID"
    strip_client_value: true

  cross_app:
    default_policy: "deny"
    whitelist:
      - from: "app-a"
        to: "app-b"
        paths: ["/api/b/notify"]
        method: "POST"
        token_ttl: "5m"
    token_secret: "${CROSS_APP_TOKEN_SECRET}"

  field_filter:
    - app: "app-a"
      strip_headers: ["X-App-A-Internal", "X-App-A-Debug"]
      strip_cookies: ["app_a_session"]
      cookie_domain: ".app-a.xxx.com"
    - app: "app-b"
      strip_headers: ["X-App-B-Internal"]
      strip_cookies: ["app_b_session"]
      cookie_domain: ".app-b.xxx.com"
```

---

#### 4.3 目录结构与文件映射

```
server/security/
├── runtime.go              ← Runtime 接口 + defaultRuntime 编排
├── protocol.go             ← 协议检测（HTTP / 非 HTTP）
├── config.go               ← 配置结构汇总
├── adapter_http.go         ← HTTP Adapter（fan-out + reduce + 帧解析/重编码）
├── adapter_generic.go      ← Generic Adapter（原样转发）
├── upstream/
│   ├── router.go           ← 1.1 域名/路径 → upstream 解析
│   └── pool.go             ← 1.2 按 upstream 分组的连接池
├── authz/
│   ├── whitelist.go        ← 2.2 跨应用白名单匹配
│   └── token.go            ← 2.2 跨应用 Token 签发/校验
├── identity/
│   └── injector.go         ← 2.1 X-App-ID 注入 + 防伪造
└── filter/
    └── scrubber.go         ← 3.1 字段过滤 + 3.2 Cookie 域隔离 + Set-Cookie 改写
```

每个文件独立可测试，不依赖其他模块的运行时状态。模块间通过接口交互，便于单元测试时 mock。