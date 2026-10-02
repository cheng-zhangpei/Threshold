# Security Runtime 用户指南

## 前言

本文档通过 IDV 智能桌面虚拟化系统的实际部署场景来描述现在的安全性拓展。

---

## 场景背景

你的公司部署了一套 IDV 智能桌面虚拟化系统，架构如下：

```
┌─────────────────────────────────────────────────────────────┐
│                      用户终端 (Debian 13)                     │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  .so 垫片 (LD_PRELOAD)                               │    │
│  │  劫持 connect/read/write，通过 TLS 隧道到安全网关      │    │
│  └─────────────────────────────────────────────────────┘    │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│              Threshold Security Gateway (安全网关)             │
│                                                              │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐       │
│  │ idv-web  │ │ keystone │ │ glance   │ │ swift    │       │
│  │ 路由+池  │ │ 路由+池  │ │ 路由+池  │ │ 路由+池  │       │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘       │
│                                                              │
│  白名单: idv-web→keystone, idv-web→glance, idv-web→swift    │
│  默认策略: deny（其他跨应用调用全部拒绝）                      │
└─────────────────────────────────────────────────────────────┘
        │               │               │               │
        ▼               ▼               ▼               ▼
┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
│   idv-web    │ │   keystone   │ │   glance     │ │   swift      │
│  Flask Web   │ │  身份认证     │ │  公有镜像     │ │  私有镜像     │
│  Debian 13   │ │  CentOS 7    │ │  CentOS 7    │ │  CentOS 7    │
│ 192.168.1.10 │ │ 192.168.2.10 │ │ 192.168.2.11 │ │ 192.168.2.12 │
│  :5000       │ │  :5000       │ │  :9292       │ │  :8080       │
└──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘
    子网 192.168.1.0/24       子网 192.168.2.0/24 (OpenStack 集群)
```

### 四个服务的职责

| 服务 | 职责 | 部署位置 | 端口 |
|------|------|----------|------|
| idv-web | IDV 系统主应用（Flask），处理用户登录、镜像管理、VM 管理、安全策略 | Debian 13 客户端 | 5000 |
| keystone | OpenStack 身份认证，校验用户登录凭证 | CentOS 7 服务端 | 5000 |
| glance | OpenStack 公有镜像仓库，管理基础模板镜像 | CentOS 7 服务端 | 9292 |
| swift | OpenStack 私有镜像仓库，存储加密后的用户私有镜像和版本 | CentOS 7 服务端 | 8080 |

### 业务调用关系

```
用户浏览器 ──→ idv-web                    ✅ 用户访问 Web 应用

idv-web ──→ keystone /v3/auth/tokens      ✅ 登录认证
idv-web ──→ glance /v2/images             ✅ 查看/下载公有镜像
idv-web ──→ swift /v1/AUTH_*              ✅ 查看/下载/上传私有镜像

keystone ──→ idv-web 任意                  ❌ keystone 不能反向调 Web
glance   ──→ idv-web 任意                  ❌ glance 不能反向调 Web
glance   ──→ swift 任意                    ❌ glance 不能调 swift
swift    ──→ keystone 任意                 ❌ swift 不能调 keystone
keystone ──→ glance 任意                   ❌ keystone 不能调 glance
```

### 安全要求

1. **路由隔离**: 四个服务的后端地址池完全分离，无交集
2. **身份注入**: 网关注入 `X-App-ID`，后端可校验请求归属
3. **跨应用控制**: 只允许 idv-web 单向调用 keystone/glance/swift 的特定接口
4. **数据隔离**: keystone 的 token 不泄漏到 glance/swift；swift 的加密密钥不泄漏到其他服务
5. **Cookie 隔离**: 每个服务使用独立的 Cookie 域

---

## 完整配置文件

```yaml
security_runtime:
  enabled: true

  upstream:
    apps:
      # ── IDV Web 应用 ──
      - id: "idv-web"
        domains: ["idv.example.com"]
        paths: ["/api/*", "/web/*"]
        backends:
          - "192.168.1.10:5000"
        subnet: "192.168.1.0/24"
        lb_policy: "round_robin"
        pool:
          max_per_host: 30
          min_idle: 5
          local_addr: "192.168.1.1:0"
          max_lifetime: "120s"
          max_idle: "5m"

      # ── OpenStack Keystone 身份认证 ──
      - id: "keystone"
        domains: ["keystone.example.com"]
        paths: ["/v3/*"]
        backends:
          - "192.168.2.10:5000"
        subnet: "192.168.2.0/24"
        lb_policy: "round_robin"
        pool:
          max_per_host: 20
          min_idle: 3
          local_addr: "192.168.2.1:0"
          max_lifetime: "60s"
          max_idle: "3m"

      # ── OpenStack Glance 公有镜像 ──
      - id: "glance"
        domains: ["glance.example.com"]
        paths: ["/v2/images/*", "/v2/tasks/*"]
        backends:
          - "192.168.2.11:9292"
        subnet: "192.168.2.0/24"
        lb_policy: "round_robin"
        pool:
          max_per_host: 10
          min_idle: 2
          local_addr: "192.168.2.1:0"
          max_lifetime: "300s"
          max_idle: "10m"

      # ── OpenStack Swift 私有镜像 ──
      - id: "swift"
        domains: ["swift.example.com"]
        paths: ["/v1/*"]
        backends:
          - "192.168.2.12:8080"
        subnet: "192.168.2.0/24"
        lb_policy: "round_robin"
        pool:
          max_per_host: 15
          min_idle: 3
          local_addr: "192.168.2.1:0"
          max_lifetime: "300s"
          max_idle: "10m"

  pool_manager:
    apps:
      - app_id: "idv-web"
        local_addr: "192.168.1.1:0"
        max_per_host: 30
        min_idle: 5
      - app_id: "keystone"
        local_addr: "192.168.2.1:0"
        max_per_host: 20
        min_idle: 3
      - app_id: "glance"
        local_addr: "192.168.2.1:0"
        max_per_host: 10
        min_idle: 2
      - app_id: "swift"
        local_addr: "192.168.2.1:0"
        max_per_host: 15
        min_idle: 3

  identity:
    header: "X-App-ID"

  cross_app:
    default_policy: "deny"
    whitelist:
      # idv-web → keystone: 登录认证
      - from: "idv-web"
        to: "keystone"
        paths: ["/v3/auth/tokens"]
        method: "POST"
      # idv-web → glance: 查看公有镜像列表
      - from: "idv-web"
        to: "glance"
        paths: ["/v2/images"]
        method: "GET"
      # idv-web → glance: 下载公有镜像
      - from: "idv-web"
        to: "glance"
        paths: ["/v2/images/*/file"]
        method: "GET"
      # idv-web → glance: 上传镜像
      - from: "idv-web"
        to: "glance"
        paths: ["/v2/images"]
        method: "POST"
      # idv-web → glance: 删除镜像
      - from: "idv-web"
        to: "glance"
        paths: ["/v2/images/*"]
        method: "DELETE"
      # idv-web → swift: 私有镜像全量操作
      - from: "idv-web"
        to: "swift"
        paths: ["/v1/*"]
        method: ""

  field_filter:
    # IDV Web 的内部调试信息
    - app: "idv-web"
      strip_headers:
        - "X-IDV-Internal"
        - "X-IDV-Debug"
        - "X-IDV-Trace"
      strip_cookies:
        - "idv_session"
        - "idv_csrf"
      cookie_domain: ".idv.example.com"

    # Keystone 的内部信息
    - app: "keystone"
      strip_headers:
        - "X-Keystone-Internal"
        - "X-Keystone-Admin-Token"
      strip_cookies:
        - "keystone_token"
      cookie_domain: ".keystone.example.com"

    # Glance 的内部信息
    - app: "glance"
      strip_headers:
        - "X-Glance-Internal"
        - "X-Glance-Registry"
      strip_cookies:
        - "glance_session"
      cookie_domain: ".glance.example.com"

    # Swift 的内部信息
    - app: "swift"
      strip_headers:
        - "X-Swift-Internal"
        - "X-Swift-Account-Key"
        - "X-Swift-Storage-Policy"
      strip_cookies:
        - "swift_session"
      cookie_domain: ".swift.example.com"
```

---

## 逐块详解

### 第一块: upstream — 四个服务的定义

#### idv-web: IDV 主应用

```yaml
- id: "idv-web"
  domains: ["idv.example.com"]
  paths: ["/api/*", "/web/*"]
  backends: ["192.168.1.10:5000"]
  subnet: "192.168.1.0/24"
  pool:
    max_per_host: 30
    min_idle: 5
    local_addr: "192.168.1.1:0"
    max_lifetime: "120s"
    max_idle: "5m"
```

**为什么这样配**:

- **`id: "idv-web"`**: 应用标识。白名单和字段过滤都引用这个名字
- **`domains: ["idv.example.com"]`**: 用户浏览器访问 `idv.example.com` 时，网关路由到 idv-web
- **`paths: ["/api/*", "/web/*"]`**: IDV 的 API 路由在 `/api/` 下，页面路由在 `/web/` 下。两个路径前缀都路由到 idv-web
- **`backends: ["192.168.1.10:5000"]`**: Flask 应用监听在 Debian 客户端的 5000 端口
- **`subnet: "192.168.1.0/24"`**: Debian 客户端所在子网。非 HTTP 协议（如 crosvm 的 TCP 连接）通过子网匹配路由
- **`local_addr: "192.168.1.1:0"`**: 网关连接 idv-web 时从 `eth0`（192.168.1.0/24 网段的网卡）出去
- **`max_per_host: 30`**: idv-web 只有一个实例，但并发用户多，连接池开大
- **`max_lifetime: "120s"`**: Flask 的 gunicorn worker 有超时，连接存活时间不宜太长

#### keystone: 身份认证

```yaml
- id: "keystone"
  domains: ["keystone.example.com"]
  paths: ["/v3/*"]
  backends: ["192.168.2.10:5000"]
  subnet: "192.168.2.0/24"
  pool:
    local_addr: "192.168.2.1:0"
    max_lifetime: "60s"
```

**为什么这样配**:

- **`domains: ["keystone.example.com"]`**: Keystone 的独立域名
- **`paths: ["/v3/*"]`**: Keystone API v3 的所有路径
- **`backends: ["192.168.2.10:5000"]`**: Keystone 运行在 CentOS 7 上
- **`subnet: "192.168.2.0/24"`**: OpenStack 集群所在的子网。注意 glance 和 swift 也在这个子网中
- **`local_addr: "192.168.2.1:0"`**: 网关连接 Keystone 时从 `eth1`（OpenStack 子网的网卡）出去
- **`max_lifetime: "60s"`**: Keystone 的 token 有效期通常较短，连接也不需要太长

**注意**: keystone 和 glance/swift 共享同一个子网 `192.168.2.0/24`，但它们的 backend 地址不同（`192.168.2.10` vs `192.168.2.11` vs `192.168.2.12`），所以不会交叉。

#### glance: 公有镜像

```yaml
- id: "glance"
  domains: ["glance.example.com"]
  paths: ["/v2/images/*", "/v2/tasks/*"]
  backends: ["192.168.2.11:9292"]
  pool:
    max_per_host: 10
    max_lifetime: "300s"
    max_idle: "10m"
```

**为什么这样配**:

- **`paths: ["/v2/images/*", "/v2/tasks/*"]`**: Glance API 包含镜像管理和任务管理两个路径前缀
- **`max_per_host: 10`**: 公有镜像操作频率低于 idv-web，连接池小一些
- **`max_lifetime: "300s"`**: 镜像下载是长连接（大文件传输），连接存活时间要长
- **`max_idle: "10m"`**: 空闲连接保持更久，因为管理员可能连续操作多个镜像

#### swift: 私有镜像

```yaml
- id: "swift"
  domains: ["swift.example.com"]
  paths: ["/v1/*"]
  backends: ["192.168.2.12:8080"]
  pool:
    max_per_host: 15
    max_lifetime: "300s"
    max_idle: "10m"
```

**为什么这样配**:

- **`paths: ["/v1/*"]`**: Swift API v1 的所有路径，包括容器操作和对象操作
- **`max_per_host: 15`**: 私有镜像操作包括上传（大文件分片）、下载、删除，需要中等连接数
- **`max_lifetime: "300s"`**: 大镜像的 SM4-GCM 加密上传是长连接

---

### 第二块: pool_manager — 连接池覆盖

```yaml
pool_manager:
  apps:
    - app_id: "idv-web"
      local_addr: "192.168.1.1:0"
    - app_id: "keystone"
      local_addr: "192.168.2.1:0"
    - app_id: "glance"
      local_addr: "192.168.2.1:0"
    - app_id: "swift"
      local_addr: "192.168.2.1:0"
```

**为什么需要这一块**:

网关有双网卡：
- `eth0: 192.168.1.1` — 连接 Debian 客户端子网
- `eth1: 192.168.2.1` — 连接 OpenStack 集群子网

`pool_manager` 确保每个应用的连接从正确的网卡出去。如果 idv-web 的连接从 eth1 出去，会因为路由不通而失败；如果 keystone 的连接从 eth0 出去，也会因为不在同一子网而失败。

---

### 第三块: identity — 身份注入

```yaml
identity:
  header: "X-App-ID"
```

**为什么需要**:

当 idv-web 调用 keystone 时，网关会在请求中注入 `X-App-ID: idv-web`。Keystone 可以检查这个 Header，确认请求来自 IDV 系统而不是其他来源。

**安全机制**: 网关永远丢弃客户端传入的 `X-App-ID`，永远注入网关确定的值。即使攻击者伪造 `X-App-ID: keystone`，网关也会替换为路由结果 `idv-web`。

**后端校验建议**: Keystone 可以配置只接受 `X-App-ID: idv-web` 的请求，拒绝其他来源。

---

### 第四块: cross_app — 跨应用白名单

```yaml
cross_app:
  default_policy: "deny"
  whitelist:
    - from: "idv-web"
      to: "keystone"
      paths: ["/v3/auth/tokens"]
      method: "POST"
    - from: "idv-web"
      to: "glance"
      paths: ["/v2/images"]
      method: "GET"
    - from: "idv-web"
      to: "glance"
      paths: ["/v2/images/*/file"]
      method: "GET"
    - from: "idv-web"
      to: "glance"
      paths: ["/v2/images"]
      method: "POST"
    - from: "idv-web"
      to: "glance"
      paths: ["/v2/images/*"]
      method: "DELETE"
    - from: "idv-web"
      to: "swift"
      paths: ["/v1/*"]
      method: ""
```

**为什么这样配**:

#### idv-web → keystone: 登录认证

```yaml
- from: "idv-web"
  to: "keystone"
  paths: ["/v3/auth/tokens"]
  method: "POST"
```

- **场景**: 用户在登录页输入 OpenStack 用户名和密码，idv-web 调用 Keystone 的 `/v3/auth/tokens` 接口验证身份
- **只允许 POST**: Keystone 的 token 签发接口只接受 POST 请求
- **只允许 `/v3/auth/tokens`**: idv-web 只需要调用 token 签发接口，不需要访问 Keystone 的其他管理接口

#### idv-web → glance: 公有镜像操作

```yaml
- from: "idv-web"
  to: "glance"
  paths: ["/v2/images"]
  method: "GET"
- from: "idv-web"
  to: "glance"
  paths: ["/v2/images/*/file"]
  method: "GET"
- from: "idv-web"
  to: "glance"
  paths: ["/v2/images"]
  method: "POST"
- from: "idv-web"
  to: "glance"
  paths: ["/v2/images/*"]
  method: "DELETE"
```

- **查看镜像列表**: `GET /v2/images` — 用户进入「公有镜像」页面时调用
- **下载镜像**: `GET /v2/images/{id}/file` — 用户点击「下载」时调用，触发镜像从 Glance 传输到 Debian 本地缓存
- **上传镜像**: `POST /v2/images` — 操作管理员导入基础镜像到 Glance
- **删除镜像**: `DELETE /v2/images/{id}` — 操作管理员删除公有镜像

**注意**: 这四条规则分别对应 Glance 的四个核心操作。每条规则独立匹配 method + path，不会因为「允许 GET」就自动允许 DELETE。

#### idv-web → swift: 私有镜像操作

```yaml
- from: "idv-web"
  to: "swift"
  paths: ["/v1/*"]
  method: ""
```

- **场景**: idv-web 需要对 Swift 做多种操作——创建容器、上传对象、下载对象、删除对象、查询容器列表等
- **`method: ""`**: 空 method 表示匹配任何 HTTP 方法。Swift 的 REST API 使用 GET/PUT/DELETE/POST/HEAD 多种方法，逐个写白名单太繁琐
- **`paths: ["/v1/*"]`**: Swift 的所有 API 都在 `/v1/` 下

**安全边界**: 虽然 method 为空（允许所有方法），但 from/to 是精确匹配的。只有 idv-web 能调用 swift，其他服务不能。

#### 不在白名单中的调用

| 调用方向 | 结果 | 原因 |
|----------|------|------|
| keystone → idv-web | ❌ 拒绝 | 反向调用，无白名单 |
| glance → idv-web | ❌ 拒绝 | 反向调用，无白名单 |
| swift → idv-web | ❌ 拒绝 | 反向调用，无白名单 |
| keystone → glance | ❌ 拒绝 | 同层服务互通，无白名单 |
| glance → swift | ❌ 拒绝 | 同层服务互通，无白名单 |
| swift → keystone | ❌ 拒绝 | 同层服务互通，无白名单 |
| idv-web → keystone /v3/users | ❌ 拒绝 | 路径不在白名单 |
| idv-web → glance DELETE /v2/tasks/* | ❌ 拒绝 | method 不匹配 |

---

### 第五块: field_filter — 字段过滤

```yaml
field_filter:
  - app: "idv-web"
    strip_headers:
      - "X-IDV-Internal"
      - "X-IDV-Debug"
      - "X-IDV-Trace"
    strip_cookies:
      - "idv_session"
      - "idv_csrf"
    cookie_domain: ".idv.example.com"
```

**为什么这样配**:

- **`strip_headers: ["X-IDV-Internal", "X-IDV-Debug", "X-IDV-Trace"]`**: idv-web 的开发团队在代码中使用这些 Header 做内部调试和链路追踪。这些 Header 不应该暴露给外部客户端，也不应该泄漏到 keystone/glance/swift
- **`strip_cookies: ["idv_session", "idv_csrf"]`**: idv-web 的 Session Cookie 和 CSRF Token 是 idv-web 内部使用的。当用户通过白名单调用 keystone 时，这些 Cookie 会被 strip，防止会话劫持
- **`cookie_domain: ".idv.example.com"`**: idv-web 的响应 Set-Cookie 会被改写为 `.idv.example.com` 域，浏览器不会把这些 Cookie 发送给 `keystone.example.com`

```yaml
  - app: "keystone"
    strip_headers:
      - "X-Keystone-Internal"
      - "X-Keystone-Admin-Token"
    strip_cookies:
      - "keystone_token"
    cookie_domain: ".keystone.example.com"
```

**为什么这样配**:

- **`strip_headers: ["X-Keystone-Admin-Token"]`**: Keystone 的管理员 Token 是最高权限凭证，绝对不能泄漏到 idv-web 或其他服务
- **`strip_cookies: ["keystone_token"]`**: Keystone 的 token 不应该出现在 idv-web 的响应中
- **`cookie_domain: ".keystone.example.com"`**: Keystone 的 Cookie 只在 keystone 域内有效

```yaml
  - app: "swift"
    strip_headers:
      - "X-Swift-Internal"
      - "X-Swift-Account-Key"
      - "X-Swift-Storage-Policy"
    strip_cookies:
      - "swift_session"
    cookie_domain: ".swift.example.com"
```

**为什么这样配**:

- **`strip_headers: ["X-Swift-Account-Key"]`**: Swift 的账户密钥是存储层的核心凭证，泄漏后攻击者可以直接访问所有私有镜像
- **`strip_headers: ["X-Swift-Storage-Policy"]`**: 存储策略是 Swift 内部配置，不应该暴露给客户端

---

## 数据流示例

### 示例 1: 用户登录

```
1. 用户浏览器发送 POST /api/login 到 idv-web
2. idv-web 构造 Keystone 认证请求
3. 请求通过 .so → TLS → 安全网关
4. 网关路由: Host=idv.example.com → idv-web（同应用，直接放行）
5. idv-web 处理登录逻辑，构造 Keystone token 请求
6. idv-web 发送 POST /v3/auth/tokens 到 keystone.example.com
7. 网关路由: source=idv-web, dest=keystone
8. 白名单检查: from=idv-web, to=keystone, path=/v3/auth/tokens, method=POST → 匹配，允许
9. 网关注入 X-App-ID: idv-web，strip idv_session/idv_csrf
10. 请求到达 Keystone，验证凭证，返回 token
11. 网关 strip X-Keystone-Admin-Token，改写 Set-Cookie domain
12. 响应返回 idv-web → 用户浏览器
```

### 示例 2: 下载公有镜像

```
1. 操作管理员点击「下载」公有镜像
2. idv-web 发送 GET /v2/images/{id}/file 到 glance.example.com
3. 网关路由: source=idv-web, dest=glance
4. 白名单检查: from=idv-web, to=glance, path=/v2/images/{id}/file, method=GET → 匹配，允许
5. 网关注入 X-App-ID: idv-web
6. Glance 返回镜像数据（可能是几百 MB 的 qcow2）
7. 网关 strip X-Glance-Internal，改写 Set-Cookie domain
8. 镜像数据流经网关到达 idv-web，保存到本地缓存
```

### 示例 3: 攻击者尝试横向移动

```
1. 攻击者通过某种方式获得了 idv-web 的访问权限
2. 攻击者尝试直接调用 Swift: GET /v1/AUTH_xxx/images
3. 请求通过 .so → TLS → 安全网关
4. 网关路由: source=idv-web (因为 .so 连到 idv-web 的 backend)
5. dest 路由: Host swift.example.com → swift
6. 白名单检查: from=idv-web, to=swift, path=/v1/AUTH_xxx/images, method=GET
7. path /v1/AUTH_xxx/images 匹配 /v1/*，允许通过
8. 但如果攻击者尝试调用 keystone: GET /v3/users
9. 白名单检查: from=idv-web, to=keystone, path=/v3/users, method=GET
10. 白名单只有 /v3/auth/tokens POST，/v3/users 不匹配 → 拒绝
11. 网关返回空响应（StatusBlocked），攻击失败
```

### 示例 4: Keystone 被入侵后尝试反向调用

```
1. 假设 Keystone 服务器被入侵
2. 攻击者从 Keystone 发起请求，尝试调用 idv-web
3. .so 在 Keystone 服务器上（如果有），连接到 Keystone 的 backend 192.168.2.10:5000
4. 网关路由: source=keystone
5. dest 路由: Host idv.example.com → idv-web
6. 白名单检查: from=keystone, to=idv-web → 无白名单规则 → 拒绝
7. 攻击失败。即使 Keystone 被入侵，也无法反向调用 idv-web
```

---

## 配置校验规则

网关启动时校验以下规则，违反则拒绝启动：

| 规则 | 说明 | 本场景示例 |
|------|------|------------|
| App ID 唯一 | 不同应用的 id 不能重复 | `idv-web`、`keystone`、`glance`、`swift` 各不相同 |
| Backend 不交叉 | 不同应用的 backends 不能相同 | `192.168.1.10:5000` ≠ `192.168.2.10:5000` |
| Domain 不重复 | 不同应用的 domains 不能重复 | `idv.example.com` ≠ `keystone.example.com` |
| 每个 App 有路由条件 | 每个应用至少有 domains 或 paths | 四个应用都有 |
| 每个 App 有 Backend | 每个应用至少有 backends | 四个应用都有 |
| Subnet 格式合法 | subnet 必须是合法 CIDR | `192.168.1.0/24` 和 `192.168.2.0/24` |
| 白名单 from/to 非空 | 白名单规则的 from 和 to 不能为空 | 都有 |
| 白名单 paths 非空 | 白名单规则的 paths 不能为空 | 都有 |

---

## 常见问题

### Q: keystone 和 glance/swift 都在 192.168.2.0/24 子网，会冲突吗？

不会。`subnet` 用于非 HTTP 协议的路由辅助判断。对于 HTTP 请求，路由基于域名和路径。keystone、glance、swift 的域名和路径完全不同，不会混淆。它们的 backend 地址也不同（.10、.11、.12），启动时会校验不交叉。

### Q: 为什么 swift 的白名单用 `method: ""` 而不用具体的 GET/PUT/DELETE？

因为 Swift 的 REST API 使用多种方法（GET 查看、PUT 上传、DELETE 删除、HEAD 检查、POST 更新元数据），逐个写太繁琐。用空 method 匹配所有方法。安全边界由 from/to 控制——只有 idv-web 能调用 swift。

### Q: 如果 idv-web 需要调用一个不在白名单中的接口怎么办？

在 `cross_app.whitelist` 中添加新规则。例如，如果 idv-web 需要调用 Keystone 的用户列表接口：

```yaml
- from: "idv-web"
  to: "keystone"
  paths: ["/v3/users"]
  method: "GET"
```

热加载后立即生效，不需要重启网关。

### Q: 为什么每个 app 都要配 `local_addr`？

因为网关有双网卡，连接不同子网的服务需要从不同的网卡出去。如果 idv-web 的连接从 OpenStack 子网的网卡出去，会因为路由不通而失败。

### Q: `strip_headers` 中的 `X-Keystone-Admin-Token` 是什么？

Keystone 的管理员 Token 是最高权限凭证，可以执行任何管理操作。如果这个 Token 泄漏到 idv-web 的响应中，攻击者可以通过浏览器开发者工具获取它，然后直接调用 Keystone 的管理接口。strip 确保这个 Token 不会出现在网关返回给客户端的响应中。

---

## 配置速查表

| 配置项 | 层级 | 本场景值 | 说明 |
|--------|------|----------|------|
| enabled | security_runtime | true | 启用 Security Runtime |
| id | upstream.apps | idv-web/keystone/glance/swift | 四个服务的唯一标识 |
| domains | upstream.apps | idv/keystone/glance/swift.example.com | 各服务的域名 |
| paths | upstream.apps | /api/*、/v3/*、/v2/*、/v1/* | 各服务的路径前缀 |
| backends | upstream.apps | 各服务的 IP:Port | 各服务的后端地址 |
| subnet | upstream.apps | 192.168.1.0/24 和 192.168.2.0/24 | 两个子网 |
| local_addr | pool_manager | eth0/eth1 的 IP | 双网卡绑定 |
| header | identity | X-App-ID | 注入的 Header 名 |
| default_policy | cross_app | deny | 默认拒绝跨应用 |
| from/to | cross_app.whitelist | idv-web→keystone/glance/swift | 单向白名单 |
| strip_headers | field_filter | 各服务的 Internal/Debug/Header | 敏感 Header 过滤 |
| strip_cookies | field_filter | 各服务的 session/csrf Cookie | 敏感 Cookie 过滤 |
| cookie_domain | field_filter | 各服务的 .example.com | Cookie 域隔离 |


---

## 八、Security Runtime 三种接入模式（更新）

Security Runtime 现已接入所有客户端连接模式，提供统一的安全防护：

| 模式 | 客户端 | 路径 | Runtime 接入 |
|------|--------|------|-------------|
| Mode 3 (TCP) | libthreshold.so | tcp_listener → handle → secureRoute → Runtime.Process | ✅ |
| gRPC (IDV Client) | proxy_grpc.go | handler → ProxyStream → Runtime.Process | ✅ |
| SOCKS5 | socks5/gateway.go | gateway → gRPC → handler → Runtime.Process | ✅ |

### Runtime 统一防护能力

所有三种模式共享以下安全能力：

- **路由隔离**：域名/URI 路由切分，不同应用的后端完全分离
- **身份注入**：网关注入 X-App-ID，后端可校验请求归属
- **跨应用白名单**：精细化跨应用调用权限，带时效控制
- **字段过滤**：敏感 Header/Cookie 不跨应用泄漏
- **Cookie 域隔离**：不同应用独立 Cookie 域

### 配置热加载

Security Runtime 支持热加载，无需重启服务：

```bash
# 读取本地完整 Server YAML，自动查询当前版本并提交 Runtime 配置
adminctl reload -server 127.0.0.1:50051 -config ./config/server.yaml

# 自动化系统可显式执行版本保护；版本不匹配时拒绝覆盖
adminctl reload -server 127.0.0.1:50051 -config ./config/server.yaml -expected-version 3
```

该命令需要先通过 `adminctl login` 保存管理员 Token。服务端只发布 YAML 中的 `security_runtime` 部分，并返回新版本和 SHA-256；动态关闭总开关仍需重启进程。
