# Mode2 动态密钥与 gRPC 单向 TLS 改造

## 1. 改造结论

　　Mode1/Mode2 的 gRPC 数据通道现已支持“服务端认证 TLS + 动态密钥客户端认证”。TLS 继续提供传输机密性、完整性和服务端身份校验；客户端不再依赖设备证书，而是在 `EstablishConnection` 中提交 HMAC-SHA256 连接证明。Mode2 的 SOCKS5 接入、gRPC 传输以及后续统一 Runtime/Sender 路径没有合并成同一个安全层：本次只替换接入身份认证，后续业务决策仍由指纹树、Router、Dispatch 和 Security Runtime 执行。

　　迁移是显式且原子的。只有服务端和客户端同时配置 `dynamic_key.enabled: true` 时才进入新路径；未启用时继续使用旧 mTLS。这样不会因遗漏动态密钥配置而退化为“只有 TLS 加密、没有客户端认证”。

## 2. 连接证明

　　客户端为每次连接生成 32 字节随机 nonce，并以设备 UUID 和当前时间桶派生会话密钥。HMAC 的规范化输入绑定 UserID、设备 UUID、客户端 IP、OS、时间戳、协议、目标地址和 nonce。字段采用长度前缀编码，不使用容易产生歧义的字符串拼接。服务端接受配置容忍范围内的相邻时间桶，并单独校验请求时间戳的新鲜度。

　　服务端先验证 HMAC，再原子写入 nonce 防重放缓存。错误签名不会提前占用 nonce；合法证明只能成功一次。目标地址也属于签名事实，因此访问普通后端的证明不能被替换目标后用于访问管理端或另一应用。

　　当前 master secret 仍是部署级共享秘密，通过配置指定的环境变量注入，不能写入 YAML、日志或控制面响应。它降低了设备证书签发和握手成本，但并不提供 TLS 1.3 意义上的前向保密，也不能做到单设备独立撤销；后续如需扩大部署规模，应演进为每设备密钥或由设备根密钥派生的独立凭证。

## 3. 配置与迁移

　　服务端在 `grpc.dynamic_key` 下配置开关、轮换周期、容忍时间桶和 master secret 环境变量名；客户端使用同名的顶层 `dynamic_key` 配置。两端必须使用相同的 secret、轮换周期和兼容的时钟窗口。生产环境应使用 `tls.mode: strict`，客户端只需保留 CA 路径；客户端证书字段在动态密钥模式下被忽略。

```yaml
# server.yaml
grpc:
  dynamic_key:
    enabled: true
    rotation_seconds: 60
    tolerance_buckets: 1
    master_secret_env: THRESHOLD_MASTER_SECRET
```

```yaml
# client.yaml
dynamic_key:
  enabled: true
  rotation_seconds: 60
  tolerance_buckets: 1
  master_secret_env: THRESHOLD_MASTER_SECRET
tls:
  mode: strict
  ca_cert: ./data/ca/ca.crt
```

　　启动前需在 Server 和 Client 的进程环境中注入同一个高熵 secret。任一端未配置环境变量时，动态密钥管理器拒绝启动；两端模式不一致时，TLS 握手或 `EstablishConnection` 会失败，不进行明文回退。

## 4. 失败边界

　　服务端启用动态密钥后，缺少认证模式、协议版本、nonce 或 token，以及时间戳过期、字段被篡改、密钥不一致和 nonce 重放，均在指纹匹配和 Runtime 执行之前拒绝。对客户端统一返回动态密钥认证失败，不暴露具体校验差异。SOCKS5 Gateway 将该失败映射为 CONNECT 失败，不向目标后端发送数据。

　　单向 TLS 只意味着服务端不再请求客户端证书，并不意味着关闭 TLS。错误 CA、错误服务端名称、过期服务端证书仍会导致 gRPC 通道建立失败。`tls.mode: none` 仅为显式开发模式，不应与生产动态密钥部署混用，因为它会暴露可离线分析和转发的认证报文。

## 5. Review 路径

　　建议按以下顺序审查：

1. `pkg/proto/proxy.proto`：确认 `ConnectionInit` 新增的认证字段只服务于连接准入。
2. `pkg/dynkey/manager.go`：检查时间桶派生、规范化 transcript、时间新鲜度与“验签后写 nonce”顺序。
3. `client/socks5/gateway.go`：检查 Mode2 在 SOCKS CONNECT 后、调用 `EstablishConnection` 前生成证明，且失败时不返回成功 CONNECT。
4. `client/proxy/proxy_grpc.go`：检查 Mode1 使用相同证明，避免 gRPC 降为单向 TLS 后留下未认证入口。
5. `server/grpc/handler.go`：检查动态密钥验证严格位于指纹匹配、连接上下文发布和 Runtime 之前。
6. `cmd/server/main.go` 与 `cmd/client/main.go`：检查新模式采用单向 TLS，旧配置仍安全保留 mTLS，不存在静默明文或无认证降级。
7. `client/socks5/gateway_e2e_test.go`：检查真实 SOCKS5 CONNECT、真实 gRPC 单向 TLS、合法 HMAC 成功和错误 secret 拒绝。
8. `pkg/dynkey/manager_test.go` 与 `pkg/pki/pki_test.go`：检查字段篡改、重放、陈旧时间戳、错误 secret 和无客户端证书 TLS。

## 6. 已验证边界

　　测试已覆盖合法连接、目标地址篡改、错误 master secret、nonce 重放、过期时间戳、错误签名不污染 nonce、无客户端证书的 TLS 握手，以及 SOCKS5 到 gRPC 的真实连接链。相关包已通过竞态检测，Server、Client 和 adminctl 均可完成构建。

　　本次没有把 Mode2 的历史 ProxyStream 改造成 Mode3 Stream V1，也没有改变 HTTP/通用 Adapter 的业务语义。Mode2 仍通过原有 gRPC 请求流进入已经统一的 Runtime/Sender；动态密钥只解决客户端身份认证和连接事实防篡改。
