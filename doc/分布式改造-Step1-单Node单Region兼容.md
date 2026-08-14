# 分布式改造 Step 1：单 Node / 单 Region 兼容链路

> 状态：已实现并通过测试，等待 Review
>
> 范围：Mode3 Stream V1 准入与转发主链路
>
> 不包含：Raft、多 Region、远程路由、Leader、重定向、gRPC 管理写路径迁移
>
> 日期：2026-08-09

> Mode3 v1/v2/v3 与 Stream V1 的命名和协商边界见 [Mode3 协议版本、认证方式与协商边界](./Mode3协议版本与协商边界.md)。

## 1. 本步目标

在不改变单机数据格式和 Stream V1 线协议的前提下，把原先隐含在 Server 中的单 Region 显式化，并让 Node 第一次进入真实请求链路：

```text
Mode3 Listener
    → Node
    → ShardResolver
    → Local Region 1
    → 原 Fingerprint Tree
    → Node 共享 Security Runtime
    → StreamSession 专属目标连接
```

这里的“共享连接池”指 Node 共享 SR 所拥有的 App PoolManager。Legacy HTTP/Generic Adapter 继续使用该共享池；Stream V1 是有状态 TCP，会话仍使用专属目标连接，不能从跨客户端连接池复用连接。

## 2. 分层结论

### 2.1 Node 拥有

- Mode3 Listener 和后续 gRPC 接入生命周期；
- ShardResolver 与本 Node 承载的 Region 目录；
- 全局共享 SR 及其 App 连接池；
- 后续 NodeCache、Region 路由缓存和进程级资源。

### 2.2 Region 拥有

- 一个 SlotRange 内的设备强一致状态；
- 指纹准入接口；
- RegionID、Epoch 和 SlotRange；
- 后续 Raft FSM、日志、快照和 RequestID 幂等记录。

Region 不拥有 Listener、gRPC 端口、SR、目标 TCP 会话或 App 连接池。

## 3. 新增契约

### 3.1 分片基础类型

文件：`pkg/sharding/sharding.go`

```text
RegionID = 1
Epoch = 1
SlotRange = [0, 16384)
Hash = FNV-1a-64
```

- `Descriptor` 描述 RegionID、Epoch 和半开 SlotRange；
- `Route` 携带不可变 Descriptor 和 UUID 对应 Slot；
- `Resolver` 只负责 `UUID → Route`；
- `SingleRegionResolver` 将所有合法 UUID 路由到 Region 1；
- 空 UUID、非法 RegionID/Epoch/范围立即失败。

FNV-1a-64 使用手写固定常量实现，不依赖 Go 运行时随机种子，未来 C 客户端可以复现同一测试向量。

### 3.2 LocalRegion

文件：`server/region/local.go`

`LocalRegion` 包装原 `fingerprint.Tree`，不改变 Bolt/WAL 数据格式。匹配前执行四项校验：

1. Route Descriptor 必须与本 Region 完全一致；
2. Slot 必须位于本 Region 范围；
3. Fingerprint UUID 必须非空；
4. 根据 UUID 重算的 Slot 必须等于 Route Slot。

只有校验全部通过才调用原 Fingerprint Tree。该检查是后续防止旧 Epoch、错误 Region 和越界请求继续执行安全判定的基础。

### 3.3 Node

文件：`server/node/node.go`

Node 当前持有：

- 稳定 NodeID；
- Resolver；
- `map[RegionID]RegionStore`；
- 共享 SR。

`AuthorizeStream` 的固定顺序为：

```text
校验 UUID
  → Resolver.Resolve
  → 查找本地 Region
  → Region.Match
  → 检查 Matched
  → SR.PlanStream
  → 返回 Region + App + Target 的不可变 StreamPlan
```

Region 拒绝或校验失败后不会调用 SR；Resolver 指向本 Node 未承载的 Region 时 fail-closed。Node 负责关闭共享 SR，避免多个 Region 分别创建或释放同一套 PoolManager。

## 4. 生产链路接入

涉及：

- `cmd/server/main.go`
- `server/tcp_listener/listener.go`

主程序启动时始终创建一个兼容 Node 和 Local Region 1。`distributed.enabled=false` 时 NodeID 缺省为 `local-node`，仍使用原 Fingerprint Tree。

v3 Stream 链路改为由 Node 一次完成 Region 准入和 SR RoutePlan。成功日志显式携带：

```text
region=1 epoch=1 slot=<uuid-slot>
```

Listener 聚焦 TLS、认证、能力协商、限流、目标 Dial 和 StreamSession。为了控制本次范围，Legacy v1/v2 和 gRPC 管理路径仍直接使用原 Tree。

## 5. 配置兼容

`config/server.yaml` 新增：

```yaml
distributed:
  enabled: false
  node_id: ""
  data_dir: "./data/distributed"
  sharding:
    mode: "legacy"
    hash: "fnv1a64"
    slot_count: 16384
```

当前只支持单 Region `legacy` 模式。下列情况启动时拒绝：

- `enabled=true` 但 NodeID 为空；
- 尝试使用尚未实现的 `static/meta`；
- hash 不是 `fnv1a64`；
- slot_count 不是协议常量 16384。

这避免提前接受一个实际上没有实现对应语义的分布式配置。

## 6. 不变量

1. 同一 UUID 在不同进程和重启后得到相同 Slot。
2. 当前所有 Slot 只属于 Region 1。
3. Resolver Route、Region Descriptor 和 UUID 重算 Slot 必须三者一致。
4. Region 准入成功前不能执行 SR 或目标 Dial。
5. SR 是 Node 级共享实例，不复制到 Region。
6. StreamSession 保持一会话一目标连接，不使用跨客户端连接池。
7. 单机 Bolt/WAL、Fingerprint Tree、v1/v2 和 Stream V1 协议保持不变。

## 7. Review 路径

建议按顺序：

1. `pkg/sharding/sharding.go`：类型、范围校验和固定哈希；
2. `pkg/sharding/sharding_test.go`：固定测试向量；
3. `server/region/local.go`：Route/Descriptor/Slot 三重校验；
4. `server/node/node.go`：Region 在 SR 前执行以及 fail-closed；
5. `server/node/node_test.go`：未承载 Region、指纹拒绝、SR 生命周期；
6. `server/tcp_listener/listener.go` 的 `handleStreamV1`：Node 接入位置；
7. `cmd/server/main.go`：单 Node/Region 装配；
8. `pkg/config/config.go` 与 `config/server.yaml`：默认兼容配置；
9. `scripts/e2e_mode3_stream_v1.sh`：真实日志证据门禁。

## 8. 验证结果

通过：

```text
go build ./...
go test ./pkg/config ./pkg/sharding ./server/region ./server/node
go test ./server/tcp_listener ./server/security ./server/fingerprint
go test -race ./pkg/sharding ./server/region ./server/node ./server/tcp_listener
go vet ./pkg/config ./pkg/sharding ./server/region ./server/node
go vet ./server/tcp_listener ./server/security ./server/fingerprint
```

真实 E2E 使用最新 Linux server/adminctl 和 `LD_PRELOAD threshold.so`，最终结果：

```text
MODE3_E2E_ALL_PASS
```

E2E 除原有 HTTP、Redis、12 MB 响应、1.1 MB 跨 Chunk 写入、110 会话和拒绝矩阵外，新增强制断言：

- `[node] initialized` 的 Node/Region 1 初始化日志存在；
- v3 StreamSession 日志携带 Region 1、Epoch 1 和 UUID Slot；
- 未知目标必须由 Node/SR RoutePlan 链路拒绝。

## 9. 下一步候选，不在本次实现

在进入 Raft 前还需要让设备状态的管理写路径也穿过 Node/Region：

```text
gRPC Register/Unregister/List/Match
    → Node
    → RegionStore
    → LocalRegion
    → 原 Fingerprint Tree
```

完成后，Mode3 准入和 gRPC 管理写将共同依赖 `RegionStore`。届时才能把 LocalRegion 替换成 RaftRegion，而不再次重写调用方。该步骤需要单独 Review 和确认。
