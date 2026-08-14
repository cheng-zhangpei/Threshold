# Threshold Mode3：单机流式隧道设计基线

> 文档状态：设计已收敛，单机分片前置实现和真实 E2E 已完成
>
> 当前实现：Stream V1 为默认数据面；Legacy RoundTrip 作为显式兼容路径
>
> 默认协议：Stream V1（`THRESHOLD_PROTOCOL_MODE=legacy` 可显式回归 v1/v2）
>
> 范围：Mode3；Mode1/Mode2 暂时冻结

> 版本命名、客户端选择、服务端准入和认证方式的完整边界见 [Mode3 协议版本、认证方式与协商边界](./Mode3协议版本与协商边界.md)。
>
> 最后更新：2026-08-09

## 1. 结论

Mode3 的目标是对应用提供尽可能接近原始 TCP socket 的行为。现有实现把一次 `write/send` 当作一条完整请求，并在服务端为每帧建立一次后端连接、读取到 EOF 后返回一帧响应。该模型只能覆盖特制的请求—响应后端，不能正确支持真实 TCP：

- TCP 不保留应用的 `write` 边界，协议消息可能拆分或合并；
- HTTP keep-alive、Redis pipeline/pub-sub、MySQL 等不会在每次响应后关闭连接；
- 后端可以在客户端没有新写入时主动发送数据；
- 客户端和后端可能同时发送数据；
- EOF、半关闭和网络错误属于连接事件，不属于某一条请求。

因此，Mode3 Stream V1 采用以下核心语义：

> 一个被代理的客户端 socket，对应一个 TLS 会话和一个目标 TCP 连接；帧只承载有序字节块，不代表请求或响应；两端全双工转发，直到连接关闭。

Stream V1 的单机分片前置门槛已经完成，可以开始只引入 ShardResolver 和 Data Region 状态共识。小时级 soak、扩展 syscall 兼容和流式 L7 Adapter 仍是正式生产灰度门槛，不与首轮分片提交混合。

## 2. 范围与非目标

本阶段负责：

- Mode3 TLS 会话、认证、指纹校验和目标连接的生命周期；
- 透明 TCP 字节流、背压、EOF、半关闭及错误传播；
- Security Runtime 在连接级和协议级的明确边界；
- 单机默认配置和后续分片重定向的兼容接口。

本阶段不负责：

- 修改 Mode1/Mode2 gRPC 数据链路；
- 在每个数据块上执行 Raft；
- 在线迁移一个已建立的 TCP 会话；
- 同时完成所有 L7 协议解析器；
- 通过跨客户端连接池复用有状态 TCP 会话。

## 3. 目标架构

```text
应用 socket
    │ connect/read/write/send/recv/shutdown/close
    ▼
libthreshold
    │ TLS + Mode3 帧；帧边界对应用不可见
    ▼
Mode3 Listener
    │ TLS、认证、指纹、RoutePlan、会话配额
    ▼
Stream Session
    ├── client → upstream：有序字节块
    └── upstream → client：有序字节块
    ▼
目标 TCP 服务
```

每个会话必须满足：

1. 客户端 socket、TLS 会话、目标连接一一对应。
2. 目标连接建立成功后才向客户端返回握手成功；应用的 `connect()` 不得在目标不可达时误报成功。
3. 每个方向独立保持字节顺序，帧边界不传递给应用。
4. 任一方向可独立等待或发送，不存在“一次写对应一次读”。
5. 会话结束后目标连接不得放回跨会话连接池。
6. 总内存由单帧上限和有界队列限制，不按“完整响应”缓存。

## 4. 会话状态机

```text
NEW
  → TLS_HANDSHAKE
  → MODE3_HANDSHAKE
  → AUTHENTICATED
  → ROUTE_PLANNED
  → UPSTREAM_CONNECTING
  → OPEN
      ├── client FIN  → CLIENT_HALF_CLOSED
      ├── upstream EOF → UPSTREAM_HALF_CLOSED
      └── terminal error → CLOSING
  → CLOSED
```

状态约束：

- 认证、指纹或 RoutePlan 失败：不连接目标，返回终止状态并关闭。
- 目标连接失败：不返回 OK；返回网络错误并关闭。
- `OPEN` 后的安全阻断、限流或网络错误均为终止事件，不能把错误当作零长度业务数据。
- 双向都完成或任一不可恢复错误发生后，释放 TLS、目标连接、缓冲区和会话配额。

## 5. 线协议

### 5.1 Legacy v1/v2 保持不变

现有握手继续保留：

- v1：基础握手，默认 mTLS；
- v2：基础握手 + `AuthMode` + 动态密钥 nonce/token；
- 客户端到服务端外层：`[Length:4 BE][Payload]`；
- 服务端到客户端外层：`[Status:1][Length:4 BE][Payload]`。

Legacy v1/v2 仍按旧 RoundTrip 语义工作，仅用于迁移，不静默改变其语义。

### 5.2 Stream V1 协商

新增握手 v3，用于显式协商 Stream V1。v3 保留 v1/v2 的公共字段，并把认证数据改为可扩展区：

```text
Magic(2) = "TH"
HandshakeVersion(1) = 0x03
UUIDLen(1) + UUID
AddrFamily(1) + Port(2 BE) + IP(4/16)
AuthMode(1)
RequiredCapabilities(4 BE)
OptionalCapabilities(4 BE)
AuthDataLen(2 BE) + AuthData
```

首期能力位：

| 位 | 名称 | 含义 |
|---:|---|---|
| 0 | STREAM_V1 | 数据帧是字节块，目标连接与会话一一绑定 |
| 1 | HALF_CLOSE | 支持 `shutdown(SHUT_WR)` 传播 |
| 2 | ERROR_DETAIL | 支持受限长度的结构化终止错误 |

认证数据：

- `AuthMode=mTLS`：`AuthDataLen=0`，设备身份由已验证的客户端证书绑定；
- `AuthMode=dynamic_key`：AuthData 沿用 v2 的 `NonceLen + Nonce + TokenLen + Token` 编码；
- 未知认证模式、错误长度、空 UUID 和尾随字节全部拒绝。

服务端握手响应仍使用现有响应外层。成功响应 payload：

```text
Magic(2) = "TH"
TransportVersion(1) = 0x01
SelectedCapabilities(4 BE)
MaxChunkSize(4 BE)
```

兼容规则：

- 服务端不支持任一 Required capability 时拒绝握手；未知 Optional capability 可以忽略，但不能在响应中选中；
- 新客户端必须把 `STREAM_V1` 放入 Required capabilities，并确认它已被选择，否则生产配置下连接失败，不回退到 Legacy；
- 旧服务端不能识别 v3，会明确拒绝，不会产生语义误判；
- 新服务端在迁移窗口可同时接受 v1/v2 Legacy 和 v3 Stream；
- 升级顺序为服务端先升级、客户端后升级；
- Legacy 下线条件是 Stream V1 端到端测试通过且无旧客户端连接。

### 5.3 Stream V1 数据语义

协商完成后的外层形状保持兼容：

客户端 → 服务端：

```text
[Length:4 BE][Chunk:Length]
```

服务端 → 客户端：

```text
[Status:1][Length:4 BE][Chunk:Length]
```

规则：

- `Length > 0`：业务字节块；不得解释为完整 HTTP/Redis/MySQL 消息。
- 客户端发送 `Length = 0`：仅由被拦截的 `shutdown(fd, SHUT_WR)` 产生，表示向目标执行写半关闭。
- 应用调用 `write(fd, buf, 0)` 直接返回 0，不能发送半关闭帧。
- 服务端 `StatusOK + Payload`：目标返回的业务字节。
- 服务端 `StatusEOF + Length=0`：目标读方向正常 EOF；客户端在已缓存数据耗尽后向应用返回 0。
- 终止错误只发送一次，随后关闭 TLS 会话。

状态码：

| 值 | 名称 | 阶段 | 语义 |
|---:|---|---|---|
| 0x00 | OK | 握手/数据 | 握手成功或业务字节 |
| 0x01 | BLOCKED | 握手/运行期 | 安全策略阻断，终止 |
| 0x02 | RATE_LIMITED | 握手/运行期 | 资源限制，终止 |
| 0x03 | ERROR | 握手/运行期 | 网络或协议错误，终止 |
| 0x04 | AUTH_FAILED | 握手 | 认证失败，终止 |
| 0x05 | EOF | 运行期 | 目标读方向正常结束 |

未知状态、响应中未请求/未知的能力、尾随握手字节及超过上限的帧必须拒绝，不能降级猜测。

## 6. 服务端实现边界

### 6.1 目标连接

Stream V1 不使用当前的跨请求 `ConnPool`。原因是 TCP 连接包含协议状态、事务、认证、顺序和未读数据，不能安全地交给另一个客户端 socket。

首期实现：

- 每个通过认证的会话只 `Dial` 一次；
- Dial 成功后返回握手 OK；
- 会话结束立即关闭目标连接；
- `MaxConns` 限制会话总数；
- `MaxPerHost` 后续解释为每目标并发会话上限，而不是空闲池深度。

### 6.2 双向转发

服务端包含两个有明确所有权的方向：

- client→upstream：逐帧读取、完整写入目标；
- upstream→client：从目标读取任意字节块、封装为 OK 帧并完整写入 TLS。

所有写入必须处理短写；任一方向退出时通过统一取消信号通知另一方向。关闭流程需要防重入，并保证只发送一次终止状态。

### 6.3 背压和超时

- 不缓存完整请求或完整响应；
- 每方向只允许有界缓冲；
- 目标写阻塞时停止继续读取客户端帧，由 TCP/TLS 自然施加背压；
- 客户端写阻塞时停止继续读取目标；
- `DialTimeout` 仍表示目标连接超时；
- `TLSHandshakeTimeout` 仍表示 TLS + Mode3 握手超时；
- `RequestReadTimeout` 在 Stream V1 中改解释为会话空闲超时，后续应更名；
- `ReadTimeout/WriteTimeout` 表示持续无进展的 stall timeout，不是“单次响应超时”；
- `MaxResponseSize` 不再限制连接累计返回量，迁移后由 `MaxChunkSize` 和背压替代。

## 7. libthreshold 实现边界

### 7.1 帧边界不可见

- `write/send` 可以各自产生一个或多个数据块，但服务端不得把它们当消息；
- `read/recv` 从接收缓冲区返回不超过调用者长度的字节；
- 一个服务端数据块可以被多次 `read` 消费；
- 多个数据块也可以按 socket 语义连续提供给应用；
- 收到 EOF 时，必须先排空已缓存字节，再返回 0。

### 7.2 SSL 对象所有权

OpenSSL 的 `SSL*` 不能被多个应用线程同时调用；官方线程说明明确要求同一个 SSL connection object 同一时刻只能由一个线程使用（见 [OpenSSL threads](https://docs.openssl.org/master/man7/openssl-threads/)）。不能用一把覆盖阻塞 `SSL_read` 的普通互斥锁解决，否则读线程会阻塞写线程。

目标方案是每个代理连接由一个内部 I/O owner 串行操作 `SSL*`：

- proxy fd 设为非阻塞；
- owner 通过 poll/事件循环驱动 `SSL_read/SSL_write`；
- 应用写入进入有界发送队列；
- 应用读取从有界接收缓冲区消费；
- 条件变量/事件通知应用线程可读、可写、EOF 或错误；
- close/shutdown 只提交状态变更，由 owner 完成 TLS 收尾和资源释放。

这也是后续正确支持并发读写、`SSL_ERROR_WANT_READ/WRITE` 和短写的前提。

### 7.3 syscall 兼容清单

首期必须覆盖：

- `connect/read/write/send/recv/close/shutdown`；
- 原 socket 的阻塞/非阻塞属性不能被永久改变；
- `send/recv` 的 flags 不能静默忽略；
- 只代理 `SOCK_STREAM`，UDP 不进入 Mode3；
- 连接表越界或登记失败必须关闭 TLS 并失败，不能泄漏或明文发送。

`writev/readv/sendfile/splice/dup/dup2` 作为显式后续项，在生产就绪前决定支持或明确拒绝。

## 8. Security Runtime 边界

Security Runtime 分为两层。

### 8.1 连接级策略：Stream V1 首期必须完成

在目标 Dial 之前生成不可变 `RoutePlan`：

```text
RoutePlan {
  device identity
  source app
  destination app
  resolved target
  policy decision
  inspection mode
  security config version
}
```

要求：

- 来源、目标或应用映射失败时 fail-closed；
- 握手中的任意目标地址不能直接变成开放代理；
- 跨应用授权在 Dial 前完成；
- 一个已建立会话固定使用创建时的 RoutePlan 和配置版本，不在中途换目标；
- 紧急吊销通过主动关闭会话实现，不把新旧配置混合到同一会话。

### 8.2 协议级策略：按适配器渐进实现

- Generic TCP：只执行连接级策略和字节流转发，不声称提供 L7 检查。
- HTTP：需要真正的流式 HTTP 解析器，支持拆包、请求体、keep-alive、chunked、重复头和响应边界。
- Redis/MySQL 等：只有具备对应流式解析器时才执行命令级策略。

现有 `Runtime.Process(RawPayload)` 不能对每个 Stream Chunk 调用，因为 Chunk 不是协议消息。Legacy HTTP/Generic Adapter 保留到新适配器完成，但不能作为 Stream V1 的通用数据面。

## 9. 与分片和 Raft 的关系

- 握手的设备身份用于计算 Data Region；认证和指纹读取发生在会话建立阶段。
- 分片路由只决定连接由哪个 Data Region/副本承接，不改变 Stream V1 帧语义。
- 会话建立后，业务字节不进入 Raft，也不逐帧查询 Meta Region。
- 已建立 TCP 会话不跨副本迁移；副本故障后会话终止，客户端重新握手并按缓存/重定向连接新副本。
- Region Leader 变化、分片表版本和重定向需要发生在握手阶段，不能在流中插入未协商的控制帧。
- `distributed.enabled=false` 时仍使用单 Region RoutePlan，Stream V1 行为一致。

## 10. 兼容迁移

| 阶段 | 服务端 | 客户端 | 默认行为 |
|---|---|---|---|
| A | 同时支持 Legacy 与 Stream V1 | 旧客户端 | Legacy |
| B | 同时支持两者 | 新客户端灰度 | 必须协商 Stream V1 |
| C | 统计无旧连接 | 新客户端 | Stream V1 |
| D | 删除 Legacy 数据面 | 新客户端 | Stream V1 |

迁移期间：

- Legacy 和 Stream 会话使用独立指标；
- 配置显式控制是否允许 Legacy；
- 生产环境的新客户端禁止协商失败后直连目标；
- 任何能力不一致都在握手阶段失败。

## 11. 测试矩阵

### 11.1 协议单元测试

| 场景 | 验收 |
|---|---|
| v1/v2/v3 严格解析 | 合法包通过；未知版本/认证模式、无法满足的 Required capability、尾随字节拒绝；未知 Optional capability 可忽略 |
| 分片读取帧头/载荷 | 任意拆分均能恢复相同字节 |
| 连续多个帧 | 顺序一致，无丢失和重复 |
| 超大帧 | 分配大内存前拒绝 |
| ERROR/EOF | 与业务零长度数据区分，终止只发生一次 |
| `write(..., 0)` | 返回 0，不产生 FIN |
| `shutdown(SHUT_WR)` | 产生一次 FIN，目标收到半关闭 |

### 11.2 服务端会话测试

| 场景 | 验收 |
|---|---|
| 一条 HTTP 请求拆成多个客户端帧 | 目标收到完全一致的连续字节 |
| 多条请求合在一个客户端帧 | 不解析帧为单条请求，字节不变 |
| 目标响应任意拆分 | 客户端重组后字节一致 |
| 目标主动推送 | 客户端未写入时仍可收到数据 |
| 双向同时传输 | 无死锁、无乱序 |
| 目标连接失败 | 握手不返回 OK |
| 客户端/目标半关闭 | 对应方向 EOF 正确传播 |
| 一端异常断开 | 另一方向退出，会话资源归零 |
| 慢客户端/慢目标 | 有背压，内存保持有界 |
| Listener shutdown | 活动会话终止，无 goroutine/fd 泄漏 |

### 11.3 C Hook 测试

| 场景 | 验收 |
|---|---|
| SSL 短写和 WANT_READ/WANT_WRITE | 重试正确，不重复字节 |
| 多线程同时 read/write | 同一 `SSL*` 仅由 owner 使用 |
| 原 socket 为 O_NONBLOCK | connect/read/write 行为不被永久改成阻塞 |
| MSG_PEEK/MSG_DONTWAIT/MSG_WAITALL | 支持或返回明确兼容错误，不静默忽略 |
| fd 登记失败 | TLS/fd 全部释放，不发生明文回退 |
| close 与并发 I/O | 无 UAF、双重释放或死锁 |

### 11.4 真实端到端测试

- HTTP/1.1 keep-alive：同一连接连续多请求；
- HTTP chunked request/response；
- Redis PING、pipeline、长连接和 pub/sub；
- 大于 10 MB 的连续响应，以有界内存完整传输；
- 客户端拆分写、合并写和后端主动推送；
- 100+ 并发会话和同会话双向并发；
- 动态库真实 `LD_PRELOAD`，不是只测 Go 假客户端；
- TLS 错证书、错误主机名、错误 UUID、错误动态密钥；
- 服务端 SIGTERM、目标重启和 Data Region 重定向重连。

## 12. Stream V1 验收门槛

以下条件全部满足后，单机 Mode3 才能标记为可用于分布式改造：

1. Stream V1 显式协商，不静默复用 Legacy 语义。
2. 目标连接在握手 OK 前建立，且一会话一连接。
3. HTTP keep-alive、Redis pipeline 和目标主动推送端到端通过。
4. EOF、半关闭、错误、背压和 shutdown 行为通过。
5. C Hook 并发访问不共享调用 `SSL*`。
6. 认证和目标路由 fail-closed。
7. Security Runtime 明确区分连接级策略和协议级适配器。
8. 竞态、fd/goroutine 生命周期和重复启停稳定性测试通过；小时级 soak 作为生产灰度门槛另行执行。
9. 单机默认配置不依赖 Raft，分片关闭时仍可运行。
10. 真实 `LD_PRELOAD libthreshold.so → TLS Listener → 目标服务` 端到端通过，并回归 v1/v2、动态密钥、指纹和原有安全策略。

## 13. 实施切片

每个切片独立 review，前一切片通过后再开始下一切片。

### Slice 1：协议能力模型（已完成）

只增加纯协议定义和测试，不切换 Listener 行为：

- 增加 v3 握手、Required/Optional 能力位、协商响应和 `StatusEOF` 常量；
- 严格校验未知认证模式、未知能力、空 UUID 和尾随字节；
- 增加编码/解析 round-trip 与兼容拒绝测试；
- v1/v2 现有行为保持不变。

实现说明：v3 使用独立纯协议入口，尚未接入 Listener，避免在 StreamSession 完成前误走 Legacy 数据面。Mode3 Listener 三轮回归、协议竞态检测和 `go vet` 已通过。

### Slice 2：服务端 StreamSession 内核（已完成）

- 使用 `net.Pipe` 构建不依赖 TLS 的双向字节流内核；
- 一会话一目标连接；
- EOF、半关闭、错误和取消；
- 暂不接入 Listener。

实现说明：新增独立 `StreamSession`，一个客户端连接固定绑定一个目标连接。客户端数据帧只用于恢复有序字节流；目标侧任意读到的字节立即以数据帧返回，不等待客户端请求。零长度客户端数据帧表示写方向 FIN，目标侧 EOF 以 `StatusEOF` 返回。两个方向独立运行，终止时统一关闭两端连接；写操作设置有限截止时间，错误可选择返回最长 256 字节的诊断信息。

验证说明：分帧后的字节保持、目标主动推送、双向并发大流量、真实 TCP 半关闭后回包、超限帧、空闲会话取消和构造参数校验均通过；Mode3 Listener 全包连续三轮、StreamSession 定向 race test、`go vet`、Security Runtime 全包和 `cmd/server` 编译均通过。本切片仍未接入 Listener/TLS，也未改动 libthreshold，因此不属于真实端到端验收。

### Slice 3：Listener 接入和目标 Dial 前移（已完成）

- v3 握手选择 StreamSession；
- Dial 成功后才返回 OK；
- Legacy 与 Stream 分支并存；
- 增加真实 TLS 服务端测试。

实现说明：Listener 在 TLS 后严格解析 v3，按 mTLS/dynamic-key 校验身份、指纹、限流和 `PlanStream`，目标 Dial 成功后才写协商 OK。mTLS 证书 CN 必须等于 UUID；未配置客户端 CA 时 mTLS 拒绝。未知目标、错误认证和 Dial 失败均 fail-closed。v1/v2 继续走独立 Legacy 分支。

### Slice 4：libthreshold SSL 调用所有权（已完成）

- 同一时刻只有一个线程调用 `SSL*`；
- 底层非阻塞 SSL 配合 poll，阻塞读不会长期占有 SSL 锁；
- 正确处理短写、WANT_READ/WANT_WRITE、EOF 和 shutdown。

实现说明：每连接使用 `io_lock` 串行化实际 SSL 调用，`send_lock/recv_lock` 分别保持应用读写顺序；等待 fd 可读/可写时释放 SSL 锁，因此 Redis 订阅的阻塞读和同 socket PING 写可以并行推进。接收侧只缓存一个解码帧和一次 TLS 读取余量；单次大写入在发送锁内按协商上限拆帧。

### Slice 5：Security Runtime RoutePlan（已完成连接级基线）

- 连接级 fail-closed；
- RoutePlan 固定配置版本；
- Generic TCP 走纯流式数据面，HTTP 使用后续流式适配器。

实现说明：当前 `StreamPlan` 固定目标和 AppID，未知目标拒绝；Runtime Reload 先构建并校验整个新代际，再一次交换 Router/Pool/Authz/Filter/Identity/Adapter，失败保留旧代际。存量 StreamSession 只持有握手时复制出的 plan 值，不随 Reload 改目标。`security config version` 字段将在分片元数据版本引入时一并加入，当前不伪造版本号。

边界说明：Stream V1 不调用 `Runtime.Process(RawPayload)`，所以当前只提供连接级目标隔离。Legacy HTTP Adapter 的身份注入、跨应用授权和字段过滤仍可通过显式 Legacy 模式使用；Stream HTTP/Redis 的 L7 策略需要后续真正的流式解析器。

### Slice 6：真实协议与稳定性验收（单机分片前置已完成）

- HTTP keep-alive、Redis pipeline/pub-sub；
- 并发、背压、非阻塞 socket、故障和长期运行；
- 保留 Legacy 作为显式兼容路径，不在分片提交中删除。

验证说明：真实 `LD_PRELOAD threshold.so → TLS Listener → target` 已覆盖 mTLS/dynamic-key、HTTP keep-alive、12 MB 响应、1.1 MB 跨 chunk 写入、110 个同时会话、非阻塞读取、目标主动推送、半关闭、Redis pipeline/pub-sub/同 socket 并发读写、Legacy v1/v2，以及错误密钥/证书身份/指纹/RoutePlan/CA 的拒绝矩阵。核心矩阵连续三轮通过，最终压力矩阵返回 `MODE3_E2E_ALL_PASS`。

生产门槛保留项：小时级 soak、`readv/sendfile/splice/dup*` 兼容以及 Stream L7 解析器仍应在正式生产灰度前补齐；它们不影响下一步只引入 ShardResolver 和 Data Region 状态共识。

## 14. 已确认的生命周期基线

当前已经完成：

- Listener 端口绑定成功后才发出 Ready；
- 启动失败由主程序感知；
- SIGTERM/SIGINT 关闭 Listener；
- 活动 TLS 会话在关闭时终止；
- 普通连接池和动态密钥连接池均释放；
- 生命周期测试及竞态检测通过。

后续 StreamSession 必须复用这套 Listener 生命周期，不再建立第二套关闭协议。
