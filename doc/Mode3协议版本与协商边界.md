# Mode3 协议版本、认证方式与协商边界

> 状态：协议边界说明与后续实现约束
>
> 范围：Mode3 Listener、`libthreshold.so`、Legacy v1/v2、Handshake v3、Stream Transport V1
>
> 日期：2026-08-09

## 1. 先区分两套版本号

Mode3 当前同时存在两套版本号，不能混为“三种 Stream”：

1. **Handshake Version**：客户端建立代理连接时发送的握手包版本，目前有 v1、v2、v3；
2. **Transport Version**：握手成功后使用的数据传输语义，目前只有 Stream Transport V1。

因此，`Handshake v1` 和 `Stream V1` 不是同一个概念。建议代码、日志和文档统一使用以下全名：

- Legacy Handshake V1；
- Legacy Handshake V2；
- Stream Handshake V3；
- Stream Transport V1。

## 2. 三种握手版本的准确边界

| 握手版本 | 常用认证方式 | 数据语义 | 后端连接语义 | 定位 |
|---|---|---|---|---|
| Legacy Handshake V1 (`0x01`) | mTLS | Legacy RoundTrip | 每个完整请求帧通过 SR/Adapter/Pool 完成一次 RoundTrip | 旧客户端兼容 |
| Legacy Handshake V2 (`0x02`) | dynamic-key | Legacy RoundTrip | 与 v1 相同，只扩展认证数据 | 旧客户端兼容 |
| Stream Handshake V3 (`0x03`) | mTLS 或 dynamic-key | 协商 Stream Transport V1 | 一个客户端会话绑定一个专属目标 TCP 连接 | 当前主协议 |

### 2.1 Legacy Handshake V1

v1 握手携带 UUID 和目标地址，设备身份默认通过 mTLS 客户端证书证明。握手成功后的帧被视为完整业务请求，而不是任意 TCP 字节块：

```text
TLS/mTLS
  → Legacy Handshake V1
  → 一个完整请求帧
  → SR / Legacy Adapter / 共享连接池 RoundTrip
  → 一个完整响应帧
```

它不能承诺透明支持 Redis pipeline/pub-sub、服务端主动推送、任意拆包、双向并发和 TCP 半关闭。

### 2.2 Legacy Handshake V2

v2 在公共握手字段后增加 `AuthMode + Nonce + Token`，当前客户端主要用它承载 dynamic-key。它只扩展认证，不改变 Legacy RoundTrip 数据语义。

### 2.3 Stream Handshake V3

v3 把“认证方式”和“传输能力”拆开：

- `AuthMode=mTLS`：认证数据为空，设备身份由已验证证书绑定；
- `AuthMode=dynamic_key`：认证数据携带 nonce/token；
- Required/Optional Capabilities：用于协商 `STREAM_V1`、`HALF_CLOSE`、`ERROR_DETAIL`；
- 服务端返回 `TransportVersion=1`、实际选择的能力位和最大 Chunk 大小。

协商成功后：

```text
一个客户端 TCP socket
  ↔ 一个 libthreshold TLS 会话
  ↔ 一个 Mode3 StreamSession
  ↔ 一个专属目标 TCP 连接
```

数据帧只是任意字节块，不是 HTTP 请求、Redis 命令或完整应用消息。Stream V1 不使用跨客户端共享的目标连接池。

## 3. 协议版本与认证方式是两个独立维度

客户端当前通过两个独立配置决定握手形状：

```text
THRESHOLD_PROTOCOL_MODE = stream_v1 | legacy
THRESHOLD_AUTH_MODE     = mtls | dynamic_key
```

映射关系为：

| Protocol Mode | Auth Mode | 实际握手 |
|---|---|---|
| `stream_v1` | `mtls` | Handshake v3 + mTLS |
| `stream_v1` | `dynamic_key` | Handshake v3 + dynamic-key |
| `legacy` | `mtls` | Handshake v1 |
| `legacy` | `dynamic_key` | Handshake v2 |

认证方式不应该由握手版本隐式推断。特别是 v3 同时支持两种认证方式。

## 4. 当前真实选择流程

### 4.1 客户端

`libthreshold.so` 当前行为是：

1. `THRESHOLD_PROTOCOL_MODE` 未配置时默认 `stream_v1`；
2. `THRESHOLD_AUTH_MODE` 未配置时默认 `mtls`；
3. 根据上表直接构造对应握手；
4. v3 必须成功协商 `STREAM_V1`；
5. 握手被拒绝时连接失败，**不会自动回退到 Legacy**；
6. 只有显式配置 `THRESHOLD_PROTOCOL_MODE=legacy` 才发送 v1/v2。

所以当前不是“探测服务端后自动选择最高共同版本”，而是“客户端配置决定首选协议，v3 内部再协商能力”。这种 fail-closed 行为可以避免把 Stream Chunk 静默误解释为 Legacy 请求。

### 4.2 服务端

Mode3 Listener 当前根据握手中的版本字段分流：

- v1/v2 进入 Legacy Handler；
- v3 进入 Stream V1 Handler；
- v3 Required capability 不被支持时拒绝；
- dynamic-key 全局未启用或凭证错误时拒绝；
- v3 mTLS 未配置 Client CA、没有受信客户端证书或证书 CN 不等于 UUID 时拒绝。

当前服务端尚无 `stream_only/migration/legacy_only` 版本准入配置，因此只要握手合法，v1/v2/v3 都可能进入对应处理分支。

## 5. 推荐的控制权划分

协议最终不能只由客户端决定，也不应该由服务端忽略客户端能力强行指定。推荐分三层：

### 5.1 客户端表达能力和首选项

客户端负责：

- 默认发起 v3；
- 声明 Required/Optional capabilities；
- 携带所选认证方式需要的证明材料；
- 不进行隐式 v3 → Legacy 降级。

客户端的 `protocol_mode` 应当是部署/迁移配置，不应暴露给被代理业务按连接任意修改。

### 5.2 服务端配置允许的协议范围

建议后续为 Mode3 Listener 增加一个服务端策略，而不是分别堆叠多个布尔值：

```yaml
tcplistener:
  protocol_policy: "stream_only" # stream_only | migration | legacy_only
```

语义建议：

- `stream_only`：只接受 v3，生产默认值；
- `migration`：同时接受 v1/v2/v3，仅用于滚动升级窗口；
- `legacy_only`：只接受 v1/v2，仅用于故障隔离或兼容测试，不建议长期生产使用。

服务端策略是硬上限。客户端即使发送语法合法的握手，只要不在允许范围内也必须被拒绝。

### 5.3 设备认证模式由服务端状态决定

认证方式的权威值应当来自设备状态，例如管理员配置的：

```text
Device UUID → mtls | dynamic_key
```

握手中的 `AuthMode` 只是客户端声明和认证材料，不能覆盖服务端设备策略。正确判断应为：

```text
握手 AuthMode
  → 查找设备权威 AuthMode
  → 两者不一致则拒绝
  → 一致后再验证证书或 nonce/token
```

全局 `dynamic_key.enabled` 只表示服务端是否具备 dynamic-key 能力，不代替逐设备认证模式。

## 6. 当前需要 review 的缺口

### 6.1 服务端缺少协议准入策略

当前 Listener 同时识别 v1/v2/v3，没有配置可以在迁移完成后关闭 Legacy。进入分布式阶段不会立刻破坏语义，但在正式生产收口前必须补上 `protocol_policy`，否则旧数据面会长期处于可访问状态。

### 6.2 逐设备认证模式尚未接入 Mode3 Listener

管理面已经能够保存和查询设备的 `mtls/dynamic_key` 模式，但当前 Mode3 Listener 只验证握手所声明方式对应的凭证，没有读取设备权威认证模式进行一致性检查。

这意味着“设备认证方式由管理员决定”的策略尚未形成完整闭环。建议在继续 Raft 前，随 gRPC → Node → RegionStore 的设备状态收敛一起修复：认证模式作为 Region 内设备安全状态，由 Node/Region 准入返回，Listener 只执行对应凭证校验。

## 7. 不变量

1. v1/v2 永远保持 Legacy RoundTrip 语义，不能静默升级为 Stream；
2. v3 只有成功选择 `STREAM_V1` 后才能进入 StreamSession；
3. v3 被拒绝后不得自动降级到 Legacy；
4. 协议版本和认证方式必须独立建模；
5. 服务端策略决定允许的协议集合；
6. 客户端握手表达请求与能力，不拥有最终授权权；
7. 设备认证模式由服务端权威状态决定，客户端不能自行切换；
8. Stream V1 一会话一目标连接，Legacy Pool 不进入 StreamSession；
9. 分片、Raft 和 Region 路由不改变上述线协议语义。

## 8. Review 路径

1. `libthreshold/include/config.h`：客户端协议默认值；
2. `libthreshold/src/config.c`：环境配置读取；
3. `libthreshold/src/hook.c`：Protocol Mode × Auth Mode 映射；
4. `libthreshold/src/handshake.c`：v1/v2/v3 编码和 v3 协商校验；
5. `server/tcp_listener/protocol.go`：Legacy v1/v2 格式；
6. `server/tcp_listener/stream_protocol.go`：v3 与 Stream V1 能力协商；
7. `server/tcp_listener/listener.go`：版本分流、认证和数据面入口；
8. `server/admin/store.go`：当前设备认证模式权威记录；
9. `doc/Threshold Mode3.md`：Stream V1 传输语义基线。
