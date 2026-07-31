# 三应用隔离域互通测试报告

## 一、测试背景

验证 Security Runtime 在多应用隔离域场景下的路由隔离、跨应用权限控制和数据隔离能力。模拟真实生产环境中三个独立应用通过安全代理网关互通的场景。

---

## 二、测试拓扑

```
┌─────────────────────────────────────────────────────────────────┐
│                    Threshold Security Gateway                    │
│                                                                  │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐                   │
│  │ app-a    │    │ app-b    │    │ app-c    │                   │
│  │ Router   │    │ Router   │    │ Router   │                   │
│  │ +Pool    │    │ +Pool    │    │ +Pool    │                   │
│  └────┬─────┘    └────┬─────┘    └────┬─────┘                   │
│       │               │               │                         │
│  ┌────┴─────┐    ┌────┴─────┐    ┌────┴─────┐                   │
│  │Scrubber  │    │Scrubber  │    │Scrubber  │                   │
│  │Injector  │    │Injector  │    │Injector  │                   │
│  └──────────┘    └──────────┘    └──────────┘                   │
│                                                                  │
│  Whitelist:                                                      │
│    app-a → app-b /api/b/notify POST                             │
│    app-b → app-c /api/c/data  GET                               │
│    其他跨应用: deny                                               │
└─────────────────────────────────────────────────────────────────┘
        │               │               │
        ▼               ▼               ▼
┌──────────────┐ ┌──────────────┐ ┌──────────────┐
│  app-a 集群   │ │  app-b 集群   │ │  app-c 集群   │
│  子网 10.0.1  │ │  子网 10.0.2  │ │  子网 10.0.3  │
│  :18081      │ │  :18082      │ │  :18083      │
└──────────────┘ └──────────────┘ └──────────────┘
```

### 应用配置

| 应用 | 子网 | 域名路由 | 路径路由 | 后端 |
|------|------|----------|----------|------|
| app-a | 10.0.1.0/24 | `app-a.threshold.local` | `/api/a/*` | 127.0.0.1:18081 |
| app-b | 10.0.2.0/24 | `*.app-b.svc.local` | `/api/b/*` | 127.0.0.1:18082 |
| app-c | 10.0.3.0/24 | `app-c.internal` | `/api/c/*` | 127.0.0.1:18083 |

### 路由方式

- **app-a**: 域名精确匹配 `app-a.threshold.local`
- **app-b**: 通配符域名匹配 `*.app-b.svc.local`（模拟 K8s Service 场景）
- **app-c**: 域名精确匹配 `app-c.internal`

### 跨应用白名单

```yaml
cross_app:
  default_policy: "deny"
  whitelist:
    - from: "app-a"
      to: "app-b"
      paths: ["/api/b/notify"]
      method: "POST"
    - from: "app-b"
      to: "app-c"
      paths: ["/api/c/data"]
      method: "GET"
```

仅允许两条跨应用路径，其余全部拒绝。

---

## 三、测试场景与结果

### Phase 1: 同应用通信

验证每个应用内部的路由正确性。

| # | 场景 | 路由方式 | 结果 |
|---|------|----------|------|
| P1.1 | app-a → app-a，Host: `app-a.threshold.local` | 域名精确匹配 | ✅ 通过 |
| P1.2 | app-b → app-b，Host: `web-0.app-b.svc.local` | 通配符域名匹配 | ✅ 通过 |
| P1.3 | app-c → app-c，Host: `app-c.internal` | 域名精确匹配 | ✅ 通过 |

**结论**: 三种域名路由方式（精确、通配符、内部域名）均正确工作。

---

### Phase 2: 跨应用白名单

验证白名单的精确匹配能力。

| # | 场景 | 预期 | 结果 |
|---|------|------|------|
| P2.1 | app-a → app-b `/api/b/notify` POST | 通过（白名单匹配） | ✅ 通过 |
| P2.2 | app-a → app-b `/api/b/users` GET | 拒绝（路径不在白名单） | ✅ 拒绝 |
| P2.3 | app-a → app-b `/api/b/notify` GET | 拒绝（method 不匹配） | ✅ 拒绝 |
| P2.4 | app-b → app-c `/api/c/data` GET | 通过（白名单匹配） | ✅ 通过 |
| P2.5 | app-b → app-c `/api/c/admin` GET | 拒绝（路径不在白名单） | ✅ 拒绝 |

**结论**: 白名单精确到 from/to/path/method 四维度，不在白名单中的跨应用请求全部被拒绝。

---

### Phase 3: 链式通信与反向调用

验证跨应用调用的单向性和不可链式穿透。

| # | 场景 | 预期 | 结果 |
|---|------|------|------|
| P3.1 | app-a → app-c 直接调用 | 拒绝（无白名单） | ✅ 拒绝 |
| P3.2 | app-b → app-a 反向 | 拒绝（白名单是单向的） | ✅ 拒绝 |
| P3.3 | app-c → app-a 反向 | 拒绝 | ✅ 拒绝 |
| P3.4 | app-c → app-b 反向 | 拒绝 | ✅ 拒绝 |

**结论**:
- 白名单是单向的：app-a→app-b 允许不代表 app-b→app-a 允许
- 不能链式穿透：即使 app-a→app-b 和 app-b→app-c 都允许，app-a 也不能直接调用 app-c
- 每次跨应用调用都独立校验白名单

---

### Phase 4: 数据隔离

验证每个应用的敏感数据被独立过滤。

| # | 场景 | 验证点 | 结果 |
|---|------|--------|------|
| P4.1 | app-a 请求 | `X-App-A-Secret` 被 strip | ✅ 过滤 |
| P4.2 | app-a 响应 | Set-Cookie domain → `.app-a.threshold.local` | ✅ 改写 |
| P4.3 | app-b 响应 | `X-App-B-Secret` 被 strip | ✅ 过滤 |
| P4.4 | app-b 响应 | Set-Cookie domain → `.app-b.svc.local` | ✅ 改写 |
| P4.5 | app-c 响应 | `X-App-C-Secret` 被 strip | ✅ 过滤 |

**结论**: 每个应用的 Scrubber 独立工作，请求侧和响应侧的敏感字段都被过滤，Cookie domain 被改写为各自应用的域。

---

### Phase 5: 跨应用数据泄漏

验证跨应用调用时，源应用的私有数据不会泄漏到目标应用。

| # | 场景 | 验证点 | 结果 |
|---|------|--------|------|
| P5.1 | app-a → app-b（白名单通过） | `app_a_session` 不出现在 app-b 的请求中 | ✅ 不泄漏 |
| P5.2 | app-b → app-c（白名单通过） | `app_b_session` 不出现在 app-c 的请求中 | ✅ 不泄漏 |

**结论**: 即使跨应用调用被白名单允许，源应用的私有 Cookie 仍然被 Scrubber 过滤，不会泄漏到目标应用。

---

### Phase 6: 并发跨应用隔离

验证并发场景下跨应用请求的独立性。

| # | 并发请求 | 预期 | 结果 |
|---|----------|------|------|
| P6.1 | app-a → app-b /api/b/notify POST | 通过 | ✅ 通过 |
| P6.2 | app-a → app-b /api/b/users GET | 拒绝 | ✅ 拒绝 |
| P6.3 | app-b → app-c /api/c/data GET | 通过 | ✅ 通过 |
| P6.4 | app-b → app-a /api/a/vms GET | 拒绝 | ✅ 拒绝 |

四个请求并发执行（2 允许 + 2 拒绝），结果完全独立，互不影响。

---

## 四、关键发现

### 4.1 白名单的精确性

白名单匹配是四维度精确匹配：`from` + `to` + `path` + `method`。任何一个维度不匹配都会导致拒绝。这意味着：
- 同一对应用之间的不同接口可以有不同权限
- 同一接口的不同 HTTP 方法可以有不同权限
- 白名单不会因为「应用 A 可以调用应用 B 的某个接口」就放开所有接口

### 4.2 白名单的单向性

白名单规则 `{from: app-a, to: app-b}` 只允许 app-a → app-b，不允许 app-b → app-a。这是正确的安全设计：
- 前端应用可能需要调用后端服务的通知接口
- 但后端服务不应该反向调用前端应用
- 单向性确保了调用方向的可控性

### 4.3 数据隔离的完整性

数据隔离在两个层面生效：
1. **请求侧**: 源应用的私有 Header/Cookie 在转发前被 strip
2. **响应侧**: 目标应用的私有 Header/Cookie 在返回前被 strip + Cookie domain 改写

即使跨应用调用被白名单允许，数据仍然严格隔离。

### 4.4 路由的多样性

三种域名路由方式均正确工作：
- 精确域名: `app-a.threshold.local`
- 通配符域名: `*.app-b.svc.local`（匹配 `web-0.app-b.svc.local`）
- 内部域名: `app-c.internal`

在生产环境中，这覆盖了：
- 传统应用的固定域名
- K8s Service 的通配符域名
- 内部服务的自定义域名

---

## 五、复现方式

```bash
cd /mnt/a/personal_project/Threshold

# 1. 启动三个 mock 后端
python3 test/server/http_server.py &          # port 8080 (通用)
python3 /tmp/backend_b.py &                    # port 18082
python3 /tmp/backend_c.py &                    # port 18083

# 2. 启动 server (使用三应用配置)
./bin/server -config /tmp/test_server3.yaml &

# 3. 注册设备
./bin/adminctl init -passcode <code> -user admin -pass admin123 -server 127.0.0.1:15051
./bin/adminctl login -server 127.0.0.1:15051 -user admin -pass admin123 -ttl 24h
./bin/adminctl register -server 127.0.0.1:15051 -uuid <uuid> -os linux -ip 127.0.0.1

# 4. 运行测试
LD_PRELOAD=./libthreshold/build/threshold.so \
  THRESHOLD_PROXY_PORT=19999 \
  THRESHOLD_CA_CERT=./data/ca/ca.crt \
  THRESHOLD_CLIENT_CERT=./data/certs/test-device-001.crt \
  THRESHOLD_CLIENT_KEY=./data/certs/test-device-001.key \
  python3 scripts/e2e_3app.py
```

---

## 六、测试环境配置

### /tmp/test_server3.yaml (关键部分)

```yaml
security_runtime:
  enabled: true
  upstream:
    apps:
      - id: "app-a"
        domains: ["app-a.threshold.local"]
        paths: ["/api/a/*"]
        backends: ["127.0.0.1:18081"]
        subnet: "10.0.1.0/24"
      - id: "app-b"
        domains: ["*.app-b.svc.local"]
        paths: ["/api/b/*"]
        backends: ["127.0.0.1:18082"]
        subnet: "10.0.2.0/24"
      - id: "app-c"
        domains: ["app-c.internal"]
        paths: ["/api/c/*"]
        backends: ["127.0.0.1:18083"]
        subnet: "10.0.3.0/24"
  cross_app:
    default_policy: "deny"
    whitelist:
      - from: "app-a"
        to: "app-b"
        paths: ["/api/b/notify"]
        method: "POST"
      - from: "app-b"
        to: "app-c"
        paths: ["/api/c/data"]
        method: "GET"
  field_filter:
    - app: "app-a"
      strip_headers: ["X-App-A-Secret"]
      strip_cookies: ["app_a_session"]
      cookie_domain: ".app-a.threshold.local"
    - app: "app-b"
      strip_headers: ["X-App-B-Secret"]
      strip_cookies: ["app_b_session"]
      cookie_domain: ".app-b.svc.local"
    - app: "app-c"
      strip_headers: ["X-App-C-Secret"]
      strip_cookies: ["app_c_session"]
      cookie_domain: ".app-c.internal"
```
