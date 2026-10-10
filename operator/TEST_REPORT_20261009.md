# Operator 当前能力复核（2026-10-09）

本日后续真实扩缩容与分布式业务验收见 [SCALING_ACCEPTANCE_20261009.md](SCALING_ACCEPTANCE_20261009.md)：v4 Operator 和新版 Server 已部署，成员协调已开启。下面 v3/固定三节点描述保留为历史阶段，不作为最新验收结论。

最新补充：Operator v3 已实际部署，集群驻留控制循环的 CR→Leader→Raft→三节点动态 App 拒绝/恢复业务验收通过，配置恢复、临时设备撤销、Server/PVC 未重建。新增 Server 镜像仅推送，扩缩容没有实测。发现的 SSA 默认化冲突、修复与完整部署边界详见 RELEASE_20261009.md；下文此前阶段的“驻留镜像未升级”是历史记录。

## 本轮执行

在独立 operator 模块设置 THRESHOLD_OPERATOR_CONFIG_E2E=1，运行：

```text
go test -race ./... -count=3 -timeout 180s
go vet ./...
```

全部通过。包耗时：contract 3.971 秒、controller 11.631 秒、kubeaccess 3.129 秒、resources 36.092 秒。耗时仅代表测试运行时间，不是性能数据。源码中的自定义、示例和 demo 输入生成配置交给主项目真实 Server 解析器，本轮开启了该集成检查，不是跳过后计作通过。测试仅使用本地假 API/回环服务，没有修改真实集群，也没有修改 Operator 实现。

## 已验证的本地边界

| 范围 | 证据 |
| --- | --- |
| 控制循环 | informer LIST/WATCH、队列去重、缓存当前状态、删除 tombstone、取消退出、失败退避和成功清除重试 |
| 缓存隔离 | 不修改共享 informer 对象，拒绝跨命名空间/错误 key |
| 配置派生 | 三个独立节点 ID、同组身份、peer DNS、受控路径、认证/业务字段保留、输入不变、歧义 YAML 拒绝 |
| 资源协调 | 首次创建、重复 apply、镜像模板修改、输入 ConfigMap 修改、部分失败后重试收敛 |
| 写入保护 | 不接管异主资源；父 CR 过期、旧 PVC 身份、不可变存储变化、Pod 数漂移和 SSA 冲突拒绝 |
| HTTP 请求 | 真实动态客户端的 ApplyPatchType、fieldManager、UID/resourceVersion，不 Force，不覆盖服务器分配端口 |
| 安装/身份 | 单实例观察模式 Deployment、权限清单、SA/证书身份选择互斥、凭据错误不回退、TLS 验证 |

client-go fake 不执行真实 SSA 字段所有权、admission、CSI 或 Pod 调度；上述失败恢复/漂移测试不能写成真实集群故障注入通过。

## 真实集群证据与今天的限制

2026-10-08 已在真实 minikube 验证 CR admission、观察模式接收声明和写入模式创建派生 ConfigMap、两个 Service、三副本 StatefulSet。外部只读检查确认三个业务 Pod Running/Ready/零重启，三份独立 PVC Bound；三个 live/ready 接口均 HTTP 200。测试后端直接访问返回预期内容，未将后端直连写成网关端到端验证。

2026-10-09 本轮外部探测中 18443、31747、30249 的 TCP 连接成功，但既有证书配置访问 API 的请求超时，无法从本机重新核对最新资源/Pod/Raft 状态。TCP 成功只证明入口接受连接，不证明 relay 上游可用、TLS 完成或 Operator 当前已同步。没有据此修改网络或归因于 Operator 逻辑。当前真实状态需由 VM 本地检查。

## 结论与未实现内容

当前固定三副本、启动配置派生、资源创建与重复协调具备本地测试和真实部署证据，可以继续开发后续功能，但不等于生产级 Operator 验收完成。

- ConfigMap 更新可以改变派生启动文件，不等于已有 Server 热加载；OnDelete 不自动更换 Pod。
- App/指纹/Token 动态姿态仍由网关 gRPC 控制面负责，Operator 尚未把 CR 变化桥接到该控制面。
- replicas 仍限 3，没有 Raft ConfChange、learner 追日志/晋升或安全缩容编排。
- 没有 status、leader election、受控升级或 Helm Chart。
- 真实集群漂移修复、并发管理者冲突及扩缩容未测试；Mode2/Mode3 经网关的 Kubernetes 端到端尚未完成。

本轮不开放副本限制，不删除/重建业务资源或 PVC，不读取 Secret，不以本地测试代替真实集群验收。

## 后续真实业务验收（同日，用户授权的本地 demo）

外部 API 修复后，现有证书校验下五项只读 API 请求全部 HTTP 200，节点 Ready。三个 Threshold Pod Running/Ready/零重启，六个 live/ready 请求全部 200，三个独立 PVC Bound。随后通过 API 临时端口转发逐个绑定业务 Pod，避免 Service 随机分流导致漏测。

新增 `cmd/livecheck` 与主项目 `scripts/k8s_live_probe.go`、`scripts/k8s_acceptance.go`，连接的是已部署的三个真实 Server，不是 fake 或本地替身。所有业务 TLS 均使用真实业务 CA 并校验 threshold-client.threshold-system.svc.cluster.local，没有跳过验证。

| 实际检查 | 结果 |
| --- | --- |
| 三节点 gRPC TLS、Raft 状态 | 全通过；首次检查 ID 1/2/3，同一 Leader 1、term 2、commit/applied 5 |
| 错误动态认证 | 三节点 Mode2 拒绝；Mode3 v3 返回 AuthFailed |
| 首次管理员初始化 | 通过真实 Leader 控制面写入共识；没有覆盖已有账号 |
| 管理员凭据复制 | 三节点接受同一凭据校验；follower 发放 Token 因 leader-only 写契约被拒绝，见下述限制 |
| 未注册设备 | 正确动态密钥下，三个节点 SOCKS5 与 v3 均拒绝 |
| 独立设备注册及认证模式配置 | Leader 提交；三个节点 ListDevices 均观察到注册 |
| Mode2 正常业务 | 项目真实 SOCKS5 Gateway → gRPC → Server → 后端，每节点三次；均 HTTP 200 且正文 threshold-demo-backend-ok |
| Mode3 正常业务 | v3 线协议客户端 → Listener → Stream 转发 → 后端，每节点三次；校验 STREAM_V1 协商并重组响应，均返回正确 HTTP 200 和正文 |
| 已注册设备错误密钥 | 三节点，两条路径均拒绝 |
| v3 未授权目标、未知 Required 能力 | 三节点均拒绝；没有把协商失败当作成功或静默降级 |
| 设备撤销实际生效 | Leader 撤销独立验收 UUID 后，三个节点两条路径重新连接均拒绝；不是只检查控制面返回成功 |

正常后端请求共 18 次（3 节点 × 2 路径 × 3 轮）。验收执行退出码 0，测试设备已撤销，保留 demo 管理员用于后续开发。本机生成的 demo 管理员凭据在忽略目录 `.local/k8s/demo-admin.json`，不写入报告或提交仓库。验收主密钥/初始化口令仅在内存和子进程 stdin 中传递；读取限于指定 demo Secret 和初始化日志，未导出私钥。此段的授权读取与前述只读复核阶段不同。

实际发现并保留的限制：当前管理员登录涉及 Token 共识写入，follower 返回 `token generation failed: consensus: not leader`；设备写入等控制面操作应定向 Leader。随机 NodePort 不保证管理写请求成功。不能把本轮描述为任意副本自动转发管理写入已通过。

用户要求控制测试范围，因此本轮不继续扩展 Hook、外部业务 relay、画像/插件、故障注入或扩缩容测试。Mode3 测的是实际 v3 线协议客户端，不是 LD_PRELOAD；错误请求未到达后端没有独立请求计数证据，不额外声称已做后端零访问审计。

结论：固定三副本的真实业务与共识设备控制已通过本轮开发阶段验收，足以进入动态配置开发。下一阶段先以 Leader 定向写入验证三节点实际行为变化；不是生产全面验收通过，也不是动态配置或扩缩容已经实现。

新增工具后重新执行 operator 的 `go test ./... -timeout 90s` 和 `go vet ./...`，均通过。首次回归在受限沙箱中因 Windows 回环 socket 权限拒绝失败；允许回环访问后重跑通过，没有通过修改测试断言绕过。临时 Hook 扩展已撤回，业务源码和已部署镜像没有因本轮验收改变。

重跑命令（项目根目录先编译，再在 operator 目录执行；只用于已授权的本地 demo）：

```text
go build -o .cache/k8s-live-probe.exe ./scripts/k8s_live_probe.go
go build -o .cache/k8s-acceptance.exe ./scripts/k8s_acceptance.go
cd operator
go run ./cmd/livecheck -kubeconfig ../.local/k8s/minikube-vm/kubeconfig.yaml -probe ../.cache/k8s-live-probe.exe
go run ./cmd/livecheck -kubeconfig ../.local/k8s/minikube-vm/kubeconfig.yaml -probe ../.cache/k8s-acceptance.exe -acceptance
```

acceptance 会登录或首次初始化 demo 管理员、注册临时设备再撤销；不会重置已有管理员。测试脚本目前使用本 demo 的后端地址 10.105.117.247:8080，迁移其他环境应核对并调整，不能当作通用生产验收入口。工具不会更改 Operator ServiceAccount 权限；端口转发及读取指定 demo Secret 使用单独提供的现有 Kubernetes 测试身份。

## 动态 App 开发与真实闭环

新增 runtimepolicy 和 CR spec.runtime.apps，显式启用后通过当前 Leader 的 gRPC 接口提交路由字段。本地全量竞态回归、静态检查通过；实际验收器使用真实 informer/controller，运行在本机，不接管工作负载协调。通过 API 更新 CR：移除 demo 的 IP backend 后三个节点全返回路由阻断；恢复该 backend 后三个节点全返回正确后端 HTTP 响应。测试结束恢复原 App/CR，撤销测试设备；只新增 runtime CRD schema，镜像、部署、PVC 没有改变，三个业务 Pod 仍零重启。新镜像尚未发布/升级；详见 DYNAMIC_CONFIG_REVIEW.md 的边界与逐文件 Review。

## 逐成员/逐 Pod 协调代码验证与只读集群复核

新增 lifecycle 协调者，显式 `-membership` 才启用。CR 声明目标 3/5/7/9，内部逐 Pod 推进；身份映射保存在 status，成员查询与变更复用 ClusterControl。测试与结果区分如下：

| 验证 | 环境与证据 | 结果 |
| --- | --- | --- |
| 3→5→3→5 的资源/成员次序 | lifecycle Plan 与完整 Reconcile，fake Kubernetes/控制面；Pod 数序列 4、5、4、3、4、5，新增 ID 4、5、6、7 | 通过；不代表真实 Pod 已创建 |
| 每轮 Operator 重建与提交后响应丢失 | Reconcile 从持久化 status 与成员实态恢复，不重复添加已提交 learner | 通过 |
| 反向目标、未知成员、缺失核心 voter、未追平 learner | Plan 异常分支与序列测试 | 通过 |
| 缩容健康保护与退役 Pod 尚未消失 | 保留 Pod 不 Ready 时不 remove；旧 Pod 未消失时不重用序号启动新身份 | 通过 |
| TLS 材料缺失 | 验证真实生成的测试证书，移除新增节点 peer.key，断言未调用 ConfChange/未增 Pod | 通过 |
| 新数据目录与配置布局 | BuildBootstrapLayout 的独立 ID、Join、member-ID 数据目录和单步副本约束 | 通过 |
| 新 Pod 成为 Leader | TLS gRPC 测试中 Leader 位于 ordinal=3、Raft ID=6；凭据重读且只发给所发现 Leader | 通过 |
| Controller 协调顺序与等待 | 未完成成员步骤时不执行 App 集合；正常 Pending 不增加失败退避计数 | 通过 |
| 服务端成员/进度/墓碑视图 | 实际 Raft 库、独立 BoltDB；拒绝 follower 权威视图，验证 learner 和退役 ID | 通过 |
| 五个真实 Server 进程 | `go test ./cmd/server -run '^TestFiveServerProcessesExpansionFailoverConfig$' -count=1`：已有扩容/故障/配置测试新增管理员 GetMembership 认证及成员断言 | 通过，64.770s；不是 Operator+Kubernetes 扩缩容实测 |
| 回归 | Operator 全量 `go test -race ./...`、`go vet ./...`；Server consensus/grpc 竞态回归 | 通过 |
| 当前 minikube | clustercheck 五项 API 均 200；inspect 检查 CR、Operator、StatefulSet、Pod 与业务 Service | 只读通过 |

只读复核时 CR generation=4、replicas=3、无 membership status；三个业务 Pod、Operator 和后端均 Ready，容器重启均为 0。Operator 仍只有 -apply，Server/Operator 镜像仍是之前的固定 digest，业务 NodePort 保持 31747/30249。本轮没有升级镜像、修改 CR/副本数或读取 Secret 内容。

下一阶段的真实扩缩容验收尚未执行：须先部署支持 GetMembership 的 Server、新 Operator、status CRD/RBAC，以及新增序号 3/4 的证书和有效控制面凭据。准备后先测试单步新增/晋升，再做缩容和再扩容；不能把本章的本地回归或 Pod Ready 当成该验收已完成。详细步骤和 Review 入口见 SCALING_REVIEW.md。
