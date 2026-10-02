# 分布式改造 Step 2：版本化 Runtime 控制平面

> 状态：单机版本化写路径已完成；Raft、节点发现、多数派启动门禁和跨节点同步尚未开始。

## 1. 本步目标与边界

本步解决“运行中的网关怎样安全地接收并发布 Security Runtime 配置”，并先把 App 与跨 App Token 暴露为内置资源命令。它不启动 Raft，不探测其他 Node，也不把 CA、管理员账号或活动连接纳入同一个状态机。

原有 `ReloadSecurityRuntime` 让服务端读取一个本机文件路径。该语义在单机上可以工作，但路径在不同 Pod 中未必存在，也没有配置版本，两个管理员并发修改时可能互相覆盖。新路径由 `adminctl` 读取本地 YAML 内容，通过已认证 gRPC 提交配置正文、当前期望版本和管理员 Token。服务端只提取 `security_runtime` 资源，规范化后计算 SHA-256，并以比较交换方式提交新版本。

## 2. 当前真实调用链

管理员先登录并取得 Token。执行 `adminctl reload` 时，客户端读取指定的完整 Server YAML，先查询当前 Runtime 配置版本，再调用 `ReloadSecurityRuntime`。服务端验证 Token、限制配置正文大小、解析完整 YAML、拒绝动态关闭 Runtime，然后构造并发布完整的新 Runtime 组件。只有 Runtime 发布和 BoltDB 版本提交均成功，RPC 才返回新版本、摘要和应用时间。

如果提交版本已经落后，服务端返回版本冲突，不覆盖新配置。如果解析或 Runtime 构造失败，旧 Runtime 和旧版本保持不变。如果 Runtime 已发布但本地持久化失败，管理器会尝试重新发布上一代配置；回滚失败会作为复合错误返回，不能伪装为成功。

服务重启时，控制面优先读取 BoltDB 中最后成功提交的 Runtime 配置并重新发布。持久记录损坏、摘要不匹配或配置无法恢复时，Server 初始化失败，避免进程静默退回启动文件中的旧安全策略。第一次使用新数据库时，启动配置被登记为版本 1。

## 3. 存储抽象与 etcd 边界

`pkg/storage.VersionedStore` 只暴露版本读取和比较交换两个操作。当前 `LocalVersionedStore` 在一个 BoltDB 写事务中完成读取、版本校验和写入。该接口刻意没有向控制面泄漏 BoltDB 的闭包事务；未来 etcd 后端可把版本映射为资源版本或修订号，把比较交换映射为 Compare/Then 事务。

这一接口只是为 etcd 留出的兼容边界，当前代码没有连接 etcd。进入 Raft 阶段后也不能同时让 etcd 与 Raft 成为同一资源的双重权威：必须选择一个提交点。若 Runtime 配置进入 Raft，`VersionedStore` 应由 Raft apply 后的状态机视图实现；若选择外部 etcd，Node 只订阅已提交版本并在本地执行 Runtime 发布。

## 4. 一致性语义

当前版本表示“本节点已成功应用并持久化的 Runtime 配置”，不是文件修改次数，也不是插件内部 generation。`expected_version` 提供乐观并发控制；管理员基于版本 5 修改配置时，只有权威版本仍为 5 才能生成版本 6。

配置摘要只覆盖规范化后的 `security_runtime` 资源。提交的完整 Server YAML 中，gRPC 端口、TLS、分片常量等非 Runtime 字段不会被意外纳入该资源。状态接口只返回版本、摘要、应用时间和既有非敏感插件状态，不返回配置正文、跨应用 Token Secret 或插件私密数据。

现阶段 Runtime 发布和 BoltDB CAS 由进程内互斥锁串行化，适用于单节点。跨节点阶段不能直接让多个 Node 各自 CAS 本地 BoltDB；写请求必须先到唯一 Leader 或外部一致性存储，提交后再由各 Node 调和到同一版本。节点是否 Ready 还应区分“控制面多数派可用”和“本地已应用已提交版本”，这属于下一步集群生命周期设计。

## 5. 管理员操作

```bash
# 默认读取本地 ./config/server.yaml，自动查询当前版本后提交
adminctl reload -server 127.0.0.1:50051

# 提交指定文件
adminctl reload -server 127.0.0.1:50051 -config ./config/server.yaml

# Review 或自动化系统可显式要求当前版本，冲突时拒绝覆盖
adminctl reload -server 127.0.0.1:50051 -config ./config/server.yaml -expected-version 3

# 查看版本、摘要、应用时间和外部 Runtime 状态
adminctl runtime-status -server 127.0.0.1:50051
```

`ReloadServerConfig` 不再允许通过 `modules=security_runtime` 绕过版本化写路径。其他尚未真正注册到 GlobalReloader 的模块不能据此视为已经具备完整动态控制面。

### 5.1 App 资源命令

App 控制面没有独立的 API Version 或每 App revision。所有 App、跨应用规则和插件绑定共同属于一个 Raft Group 的安全姿态，复用全局 Runtime revision。`UpsertApp` 或 `DeleteApp` 成功一次，整体 revision 增加一次，并原子发布一代完整 Runtime。

```bash
adminctl app list -server 127.0.0.1:50051
adminctl app get -server 127.0.0.1:50051 -id app-a
adminctl app upsert -server 127.0.0.1:50051 \
  -id app-a \
  -domains app-a.example.com \
  -paths /api/a/* \
  -backends 10.0.1.10:8080,10.0.1.11:8080
adminctl app delete -server 127.0.0.1:50051 -id app-a
```

写命令默认先读取整体 revision，也可用 `-expected-version` 显式约束。Upsert 重新执行全局 Upstream、插件引用和 Runtime 构造校验；域名、Backend 或 AppID 冲突不会部分生效。Delete 在 App 仍被跨应用白名单、字段过滤或 RuntimePlugin 作用域引用时拒绝执行；属于该 App 的连接池覆盖随 App 一起删除。

现有设备 Register、Unregister、List RPC 已经由 Admin Token 保护并操作指纹树，但尚未复用本控制面的整体 revision。它们进入 Raft 前需要迁移到 Node/Region 写接口，不能简单复制 BoltDB 事务。

### 5.2 跨 App Token

```bash
adminctl cross-token issue -server 127.0.0.1:50051 \
  -from app-a -to app-b -path /api/b/jobs -method POST
```

管理员不能自行指定 Token TTL。服务端必须在当前已应用配置中找到匹配 From、To、Method 和 Path 的白名单规则，并且该规则显式配置了 `token_ttl`，才使用当前 `token_secret` 签发。返回值同时携带配置 revision 和到期时间，便于审计 Token 属于哪一代安全姿态。Token 仍然只服务于 HTTP Adapter 的跨应用操作级校验，不适用于 Mode3 的任意 TCP Chunk。

## 6. 测试证据

本步新增测试覆盖：BoltDB 首次 CAS、版本递增、旧版本冲突、Context 取消；控制面首次登记、合法配置更新、重启恢复、非法动态关闭拒绝；App 创建、查询、列表、删除、引用保护和真实 RoutePlan 变化；以及按白名单 TTL 签发并验证跨 App Token。集成验收还启动真实 loopback gRPC Server，使用与 `adminctl` 相同的生成 client 修改 App，并直接验证运行中 Runtime 的旧路由失效、新路由生效；同时验证指纹注册后连接放行、注销后拒绝。

通过的定向命令为：

```bash
go test ./pkg/storage ./pkg/config ./server/controlplane ./server/grpc ./cmd/adminctl
go test -race ./server/controlplane ./server/grpc ./cmd/adminctl
```

全仓 `go test ./...` 仍会命中本步之前已经存在的旧测试/API 漂移，包括 `cmd/client`、`server/dispatch`、`server/output`、`server/router/router_v1` 的编译问题，以及 `cmd/server` 中指纹漂移期望和并发限流期望失败。这些失败不是本步引入，但在宣称全仓测试完全通过前必须单独修复。

## 7. 建议 Review 路径

1. 从 `pkg/storage/store.go` 阅读 `VersionedStore` 的语义，再看 `pkg/storage/versioned_store.go` 的 BoltDB 原子 CAS。
2. 阅读 `server/controlplane/runtime_config.go`，重点核对首次登记、App CRUD、引用保护、Token 签发、期望版本检查、发布失败和持久化失败回滚。
3. 阅读 `pkg/proto/proxy.proto` 的 `ReloadSecurityRuntime`、App 资源和 Token 签发消息；这些消息没有额外 API Version，写入共享同一个 Runtime revision。
4. 阅读 `server/grpc/handler.go`，确认 Token 校验在任何查询、文件读取和配置变更之前，状态接口不泄漏配置正文或 Token Secret。
5. 阅读 `cmd/adminctl/main.go`，确认 CLI 的 App 写入自动查询当前 revision，Token TTL 不能由命令行指定。
6. 阅读 `server/controlplane/runtime_config_test.go` 和 `pkg/storage/versioned_store_test.go`，对照动态路由、引用删除、Token 和版本冲突测试。
7. 最后阅读 `server/grpc/controlplane_e2e_test.go` 和 `cmd/adminctl/controlplane_client_test.go`，确认 gRPC 服务、真实安全行为与 adminctl client 三者确实连通。完整接口边界见 `doc/控制平面初步交付与接口清单.md`。

Review 通过后，下一步再定义 `distributed.mode`、静态 Peer、Node 本地服务 Ready、Raft 多数派 Ready 和业务服务 Ready 的状态机；不应在本步代码上直接加入后台“嗅探后自动 Bootstrap”的行为。
