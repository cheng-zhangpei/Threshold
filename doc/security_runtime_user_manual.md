```markdown
# Security Runtime 用户手册


---

## 目录

1. [概述](#1-概述)
2. [安装与部署](#2-安装与部署)
3. [配置文件参考](#3-配置文件参考)
4. [运行与验证](#4-运行与验证)
5. [热加载](#5-热加载)
6. [日志与可观测性](#6-日志与可观测性)
7. [故障排查](#7-故障排查)
8. [安全加固建议](#8-安全加固建议)
- [附录 A: 配置字段速查](#附录-a-配置字段速查)
- [附录 B: 路由匹配规则](#附录-b-路由匹配规则)
- [附录 C: 跨应用通信流程](#附录-c-跨应用通信流程)

---

## 1. 概述

Security Runtime 是 Threshold 安全代理的安全策略执行层，位于设备认证（TLS + 指纹）之后、请求转发之前。

### 能力

| 能力 | 说明 |
|------|------|
| 路由隔离 | 按域名/路径将流量路由到不同的后端应用集群 |
| 跨应用权限控制 | 基于白名单控制应用间的调用权限 |
| 身份注入 | 向转发请求注入可信的应用身份标识 |
| 字段过滤 | 在请求/响应中过滤敏感 Header 和 Cookie |
| Cookie 域隔离 | 为每个应用设置独立的 Cookie 域 |

### 工作位置

```
客户端 .so 垫片 → TLS + 帧协议 → Threshold Server → Security Runtime → 后端应用集群
```

### 支持的协议

| 协议 | 处理方式 | 字段过滤 | 身份注入 |
|------|----------|----------|----------|
| HTTP/1.x | HTTP Adapter: 完整解析 + 路由 + 过滤 + 注入 | 是 | 是 |
| 非 HTTP (TCP) | Generic Adapter: 按目标地址路由，原样转发 | 否 | 否 |

---

## 2. 安装与部署

### 2.1 前置条件

- Go 1.21+
- TLS 证书（服务端证书、CA 证书、客户端证书）
- 设备已在指纹树中注册

### 2.2 编译

```bash
cd /path/to/Threshold
go build -o bin/server ./cmd/server/
```

### 2.3 配置文件位置

默认读取 `./config/server.yaml`，可通过命令行参数指定：

```bash
./bin/server -config /path/to/server.yaml
```

### 2.4 目录结构

```
server/security/
├── runtime.go              Runtime 接口与编排
├── protocol.go             协议检测
├── config.go               配置结构
├── adapter_http.go         HTTP 适配器
├── adapter_generic.go      非 HTTP 适配器
├── upstream/
│   ├── router.go           路由解析
│   ├── pool.go             连接池
│   └── pool_manager.go     连接池管理器
├── authz/
│   ├── whitelist.go        跨应用白名单
│   └── token.go            跨应用 Token
├── identity/
│   └── injector.go         身份注入
└── filter/
    └── scrubber.go         字段过滤
```

---

## 3. 配置文件参考

以下配置段位于 `server.yaml` 的 `security_runtime` 下。

### 3.1 总开关

```yaml
security_runtime:
  enabled: true
```

| 值      | 行为                                                       |
| ------- | ---------------------------------------------------------- |
| `true`  | 所有请求经过路由解析、白名单校验、字段过滤后转发           |
| `false` | 请求走原始转发逻辑（不解析协议，直接按握手包 Target 转发） |

- **默认值**: `false`
- **建议**: 生产环境务必设为 `true`

---

### 3.2 上游应用定义

```yaml
upstream:
  apps:
    - id: "app-a"
      domains:
        - "app-a.example.com"
        - "*.app-a.svc.cluster.local"
      paths:
        - "/api/a/*"
      backends:
        - "10.0.1.10:8080"
        - "10.0.1.11:8080"
      subnet: "10.0.1.0/24"
      lb_policy: "round_robin"
      pool:
        max_per_host: 20
        min_idle: 0
        local_addr: "10.0.1.1:0"
        max_lifetime: "60s"
        max_idle: "5m"
```

**字段说明：**

| 字段                | 类型     | 必填 | 默认值        | 说明                                                         |
| ------------------- | -------- | ---- | ------------- | ------------------------------------------------------------ |
| `id`                | string   | 是   | —             | 应用唯一标识。用于白名单的 `from`/`to`、字段过滤的 `app`、日志输出。全局不能重复，启动时校验。 |
| `domains`           | []string | 否*  | —             | 域名匹配规则。匹配 HTTP 请求的 Host header。支持精确匹配和通配符匹配（`*.example.com` 匹配任意一级子域名，不匹配根域名本身）。 |
| `paths`             | []string | 否*  | —             | 路径前缀匹配。匹配所有以指定前缀开头的 URL 路径。路径在匹配前自动做 `path.Clean()` 规范化，消除 `../` 等遍历字符。 |
| `backends`          | []string | 是   | —             | 后端服务器地址列表。支持多个（负载均衡）。格式: `IP:Port`。隔离约束: 不同应用的 backends 地址不能交叉，启动时校验。 |
| `subnet`            | string   | 否   | —             | 应用所在的子网 CIDR。用于非 HTTP 协议的路由匹配。不影响 HTTP 路由（HTTP 路由基于域名和路径）。 |
| `lb_policy`         | string   | 否   | `round_robin` | 负载均衡策略。可选值: `round_robin`（轮询）。                |
| `pool.max_per_host` | int      | 否   | `20`          | 单个 backend 最多保持的连接数。超过此数量的新连接直接关闭。  |
| `pool.min_idle`     | int      | 否   | `0`           | 预热时为每个 backend 预建的空闲连接数。设为 0 不预热。       |
| `pool.local_addr`   | string   | 否   | —             | 绑定本地网卡地址。格式: `IP:Port`（Port 为 0 由系统分配）。用途: 双网卡/双网段场景。单网卡环境不需要设置。 |
| `pool.max_lifetime` | duration | 否   | `60s`         | 连接最大存活时间。超过后被后台清理协程回收。防止长时间连接因 NAT/防火墙超时变成半死连接。 |
| `pool.max_idle`     | duration | 否   | `5m`          | 连接最大空闲时间。超过未被复用的连接被回收。建议值: 小于 `max_lifetime`。 |

> \* `domains` 和 `paths` 至少填一个。

---

### 3.3 连接池管理器（全局覆盖）

可选段。不配置时完全使用 `upstream.apps.pool` 中的值。

```yaml
pool_manager:
  apps:
    - app_id: "app-a"
      local_addr: "10.0.1.1:0"
      max_per_host: 30
      min_idle: 10
      max_lifetime: "120s"
      max_idle: "10m"
```

| 字段     | 说明                                                    |
| -------- | ------------------------------------------------------- |
| `app_id` | 对应 `upstream.apps` 中的 `id`                          |
| 其余字段 | 与 `upstream.apps.pool` 一致，覆盖对应 app 的连接池配置 |

**用途**: 运维在不修改 upstream 定义的情况下，单独调整某个应用的连接池参数。

---

### 3.4 身份注入

```yaml
identity:
  header: "X-App-ID"
```

| 字段     | 类型   | 默认值     | 说明               |
| -------- | ------ | ---------- | ------------------ |
| `header` | string | `X-App-ID` | 注入的 Header 名称 |

**安全策略**: 永远 strip 客户端传入的同名 Header + 永远注入网关确定的值，不可配置关闭。

---

### 3.5 跨应用白名单

```yaml
cross_app:
  default_policy: "deny"
  whitelist:
    - from: "app-a"
      to: "app-b"
      paths:
        - "/api/b/notify"
        - "/api/b/data"
      method: "POST"
      token_ttl: "5m"
```

**默认策略：**

| 值      | 行为                                               |
| ------- | -------------------------------------------------- |
| `deny`  | 不在白名单中的跨应用请求全部拒绝（推荐生产环境）   |
| `allow` | 不在白名单中的跨应用请求全部允许（仅用于开发调试） |

**白名单规则字段：**

| 字段        | 类型     | 必填 | 说明                                            |
| ----------- | -------- | ---- | ----------------------------------------------- |
| `from`      | string   | 是   | 源应用 ID                                       |
| `to`        | string   | 是   | 目标应用 ID                                     |
| `paths`     | []string | 是   | 允许的路径列表（精确匹配或前缀通配 `/api/b/*`） |
| `method`    | string   | 否   | 允许的 HTTP 方法（空字符串匹配任何方法）        |
| `token_ttl` | string   | 否   | 跨应用 Token 有效期（预留字段）                 |

**匹配逻辑**: `from` + `to` + `path` + `method` 四个维度全部匹配才算通过。单向性: 规则 `{from: app-a, to: app-b}` 只允许 a→b，不允许 b→a。

---

### 3.6 字段过滤

```yaml
field_filter:
  - app: "app-a"
    strip_headers:
      - "X-App-A-Internal"
      - "X-App-A-Debug"
    strip_cookies:
      - "app_a_session"
      - "app_a_csrf"
    cookie_domain: ".app-a.example.com"
```

| 字段            | 类型     | 必填 | 说明                                                         |
| --------------- | -------- | ---- | ------------------------------------------------------------ |
| `app`           | string   | 是   | 目标应用 ID。此规则对目标为该 app 的请求/响应生效。          |
| `strip_headers` | []string | 否   | 从请求和响应中删除的 Header 列表。大小写不敏感匹配。         |
| `strip_cookies` | []string | 否   | 从请求的 Cookie header 中删除的 Cookie 名称列表。只影响请求侧。如果所有 Cookie 都被删除，整个 Cookie header 会被移除。 |
| `cookie_domain` | string   | 否   | 改写响应中 Set-Cookie 的 Domain 属性。格式: 以 `.` 开头的域名。已有 Domain 则替换，没有则追加。 |

---

## 4. 运行与验证

### 4.1 启动服务

```bash
./bin/server -config ./config/server.yaml
```

启动时会输出配置摘要，包括 Security Runtime 的启用状态和上游应用数量。

### 4.2 启动时校验

网关启动时会对配置做以下校验，任一失败则拒绝启动：

| 校验项         | 说明                                          |
| -------------- | --------------------------------------------- |
| App ID 唯一    | 不同应用的 `id` 不能重复                      |
| Backend 不交叉 | 不同应用的 `backends` 地址不能相同            |
| Domain 不重复  | 不同应用的 `domains` 不能重复（大小写不敏感） |
| 路由条件存在   | 每个应用至少有 `domains` 或 `paths` 之一      |
| Backend 非空   | 每个应用至少有 1 个 `backends`                |
| Subnet 格式    | `subnet` 必须是合法的 CIDR 格式               |
| 白名单完整     | 白名单规则的 `from`、`to`、`paths` 不能为空   |
| 策略合法       | `default_policy` 只能是 `deny` 或 `allow`     |
| 过滤规则完整   | `field_filter` 中的 `app` 不能为空且不能重复  |

### 4.3 运行测试

```bash
# 单元测试
go test -v -count=1 -timeout=120s ./server/security/...

# 端到端测试
python3 scripts/e2e_full.py

# 三应用隔离域测试
python3 scripts/e2e_3app.py

# 攻击测试
python3 scripts/attack_tests.py
```

---

## 5. 热加载

运行时可以通过 API 热加载配置，不需要重启服务。

### 热加载范围

| 模块                       | 热加载支持     |
| -------------------------- | -------------- |
| `upstream`（路由规则）     | 是             |
| `cross_app`（白名单）      | 是             |
| `field_filter`（过滤规则） | 是             |
| `identity`（身份注入）     | 是             |
| `pool_manager`（连接池）   | 是             |
| `enabled`（总开关）        | 否（需要重启） |

### 热加载行为

- 更新过程中正在处理的请求使用旧配置，更新完成后新请求使用新配置
- 每个子模块内部使用 `sync.RWMutex` 保证原子性
- 校验失败时保留旧配置，不会导致服务中断
- 热加载不中断现有连接

---

## 6. 日志与可观测性

### 日志关键字

| 关键字                     | 含义                                 |
| -------------------------- | ------------------------------------ |
| `security runtime enabled` | 安全运行时已启用                     |
| `route:`                   | 路由解析错误（未匹配到 upstream）    |
| `cross-app denied`         | 跨应用请求被白名单拒绝               |
| `runtime error`            | 运行时处理错误                       |
| `StatusBlocked`            | 安全策略阻断（路由失败或白名单拒绝） |
| `StatusError`              | 网络/上游错误（后端不可达、超时等）  |

### 区分安全阻断和网络错误

| Status                 | 含义          | 触发条件                       |
| ---------------------- | ------------- | ------------------------------ |
| `StatusBlocked (0x01)` | 安全策略阻断  | 路由未匹配、白名单拒绝         |
| `StatusError (0x03)`   | 网络/上游错误 | 后端不可达、连接超时、响应过大 |

---

## 7. 故障排查

### 请求被拒绝

1. 检查日志中的 `cross-app denied` 或 `route:` 关键字
2. 如果是 `route:` 错误，检查 Host header 和 URL 路径是否匹配某个 app
3. 如果是 `cross-app denied`，检查白名单规则和 `default_policy`

### 后端连接失败

1. 检查后端服务是否在运行
2. 检查网关到后端的网络连通性
3. 如果配置了 `local_addr`，检查绑定的网卡 IP 是否正确
4. 检查 `max_per_host` 是否过小

### 字段过滤不生效

1. 检查 `field_filter` 中的 `app` 是否与路由结果一致
2. 检查 Header 名称拼写（匹配是大小写不敏感的）
3. 检查是否是响应侧的 Header

### Cookie 域隔离不生效

1. 检查 `cookie_domain` 是否填写
2. 检查格式是否正确（应以 `.` 开头）
3. 清除浏览器 Cookie 后重试

---

## 8. 安全加固建议

1. 生产环境务必设置 `default_policy: deny`
2. 白名单规则应尽可能精确（指定具体 path 和 method）
3. 为每个应用配置敏感 Header 过滤（内部调试、认证凭证、链路追踪）
4. 后端服务应校验 `X-App-ID` Header
5. 双网卡环境必须配置 `local_addr`
6. 配合网络层隔离（不同子网 + 防火墙规则）

---

## 附录 A: 配置字段速查

| 字段                                | 类型     | 必填 | 默认值        | 说明                        |
| ----------------------------------- | -------- | ---- | ------------- | --------------------------- |
| `enabled`                           | bool     | 是   | `false`       | 总开关                      |
| `upstream.apps[].id`                | string   | 是   | —             | 应用唯一标识                |
| `upstream.apps[].domains`           | []string | 否*  | —             | 域名匹配规则                |
| `upstream.apps[].paths`             | []string | 否*  | —             | 路径前缀匹配规则            |
| `upstream.apps[].backends`          | []string | 是   | —             | 后端地址列表                |
| `upstream.apps[].subnet`            | string   | 否   | —             | 子网 CIDR                   |
| `upstream.apps[].lb_policy`         | string   | 否   | `round_robin` | 负载均衡策略                |
| `upstream.apps[].pool.max_per_host` | int      | 否   | `20`          | 单 host 最大连接数          |
| `upstream.apps[].pool.min_idle`     | int      | 否   | `0`           | 预热空闲连接数              |
| `upstream.apps[].pool.local_addr`   | string   | 否   | —             | 绑定本地网卡                |
| `upstream.apps[].pool.max_lifetime` | duration | 否   | `60s`         | 连接最大存活时间            |
| `upstream.apps[].pool.max_idle`     | duration | 否   | `5m`          | 连接最大空闲时间            |
| `pool_manager.apps[].app_id`        | string   | 是   | —             | 对应的 app ID               |
| `identity.header`                   | string   | 否   | `X-App-ID`    | 注入的 Header 名称          |
| `cross_app.default_policy`          | string   | 否   | `deny`        | 默认策略                    |
| `cross_app.whitelist[].from`        | string   | 是   | —             | 源应用 ID                   |
| `cross_app.whitelist[].to`          | string   | 是   | —             | 目标应用 ID                 |
| `cross_app.whitelist[].paths`       | []string | 是   | —             | 允许的路径列表              |
| `cross_app.whitelist[].method`      | string   | 否   | —             | 允许的 HTTP 方法（空=任意） |
| `field_filter[].app`                | string   | 是   | —             | 目标应用 ID                 |
| `field_filter[].strip_headers`      | []string | 否   | —             | 需删除的 Header 列表        |
| `field_filter[].strip_cookies`      | []string | 否   | —             | 需删除的 Cookie 列表        |
| `field_filter[].cookie_domain`      | string   | 否   | —             | Set-Cookie Domain 改写值    |

> \* `domains` 和 `paths` 至少填一个。

---

## 附录 B: 路由匹配规则

### 匹配优先级

1. **域名精确匹配**: `Host == domains` 中的精确值
2. **域名通配符匹配**: `Host ~ *.example.com`
3. **路径前缀匹配**: `Path ~ /api/a/*`

域名优先于路径。如果域名匹配成功，不再检查路径。

### Target 优先路由

对于 Mode 3（Direct Connect）场景，路由优先使用握手包中的 Target 地址：

1. `ResolveByTarget(target)`: 基于握手包中的目标地址匹配 backend 或 subnet
2. `Resolve(host, path)`: 基于 HTTP Host + Path 匹配域名和路径

跨应用场景下，source app 由 Target 确定，dest app 由 Host+Path 确定。

### 路径规范化

所有路径在匹配前自动做 `path.Clean()` 规范化：

| 原始路径                     | 规范化后        |
| ---------------------------- | --------------- |
| `/api/a/../../../etc/passwd` | `/etc/passwd`   |
| `/api/a/./secret`            | `/api/a/secret` |
| `/api/a//users`              | `/api/a/users`  |
| `/api/a/users/`              | `/api/a/users`  |

规范化后的路径用于路由匹配和转发，防止路径遍历攻击。

---

## 外部 Runtime 插件运维（已实现）

　　若需要把安全动作决策交给外部微服务，应在 `security_runtime.runtime_plugins` 下显式启用插件，并配置唯一名称、插件种类、generation、外部配置文件、提交模式、App/路径作用域和操作映射；endpoint、传输方式和超时由其引用的 sidecar 提供。受管作用域内没有匹配操作时请求会被拒绝，不会自动绕过插件。旧 `sage_domains` 配置入口已删除。

　　生产环境必须使用 `transport: tls`，至少配置受信 CA；需要双向认证时同时配置客户端证书和私钥。`insecure` 仅用于本机开发。配置文件不应包含 Threshold 无需知道的密钥，插件专用配置由 Threshold 原样读取并在构建新代际时通过 `Configure` 下发，单文件上限为 1 MiB。

　　Reload 前应先确保外部插件服务可达且实现 `threshold.runtime.plugin.v1`。Threshold 会依次核对插件种类、API 版本、事务能力、配置结果和 Ready generation，全部成功才切换；失败时旧 Runtime 继续工作。运维人员可执行 `./bin/adminctl runtime-status -server 127.0.0.1:50051` 查看插件 Ready、generation、配置摘要、提交模式和作用域。

　　SAGE 使用独立适配器接入。开发时先启动 SAGE Runtime，再启动 `sage-runtime-plugin-adapter`，最后启用 Threshold 配置并 Reload。当前 SAGE 以 domain ID 保存状态，不允许用相同 domain ID 覆盖仍在服务的不同 generation；升级 manifest 时应使用新 domain ID，或滚动部署新的 SAGE/Adapter 实例。适配器入站生产连接应启用 TLS/mTLS，适配器到 SAGE 的现有南向连接仍假设位于受保护的本机边界。

　　若请求被拒绝，按顺序检查 App 与路径是否进入插件作用域、方法与路径模板是否存在、参数选择器是否能从路径或 JSON 请求体提取、插件 active generation 是否一致，以及 Commit/Abort 是否成功。不要通过关闭 fail-closed 或临时绕过受管作用域解决生产故障；应恢复正确插件代际或回滚到上一份已经验证的 Runtime 配置。详细配置与 review 路径见 `doc/security_runtime_external_plugin.md`。

---

## 附录 C: 跨应用通信流程

```
 ① 客户端 .so 连接到 app-a 的 backend
 ② 握手包: Target=app-a-backend
 ③ HTTP 请求: Host=app-b.example.com, Path=/api/b/notify
 ④ sourceApp = ResolveByTarget(Target) → app-a
 ⑤ destApp   = Resolve(Host, Path)     → app-b
 ⑥ isCrossApp = (app-a != app-b)       → true
 ⑦ Whitelist.Check(from=app-a, to=app-b, path=/api/b/notify, method=POST) → allowed
 ⑧ ScrubRequest(headers, app-b)        → strip app-b 的敏感 headers
 ⑨ Inject(headers, app-b)              → 注入 X-App-ID: app-b
 ⑩ forward(app-b)                      → 发送到 app-b 的 backend
 ⑪ ScrubResponse(respHeaders, app-b)   → strip 响应中的敏感 headers
```

```
