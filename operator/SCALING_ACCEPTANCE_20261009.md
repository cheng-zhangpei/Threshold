# minikube 真实功能与扩缩容验收（2026-10-09）

## 环境与结论口径

本次通过现有 TLS Kubernetes API 操作真实驻留 Operator 和真实 Threshold Pod，业务探针逐 Pod 建立临时端口转发，不启动本地替代控制器、不用 fake Server 证明集群能力。minikube 只有一个物理节点，因此本报告不能证明跨宿主机高可用、真实网络分区容错或生产规模负载能力。Mode2 使用项目 SOCKS5 Gateway；Mode3 使用真实 v3 线协议探针，不等价于已测试 LD_PRELOAD Hook 或外部 NodePort 链路。

本轮扩缩容、动态 App 与故障恢复验收通过；不以 Pod Ready 代替业务成功。下面明确区分已执行能力与本轮未覆盖边界。

## 已完成的真实验收

| 项目 | 实际证据与结果 |
| --- | --- |
| 初始三节点业务 | 设备未登记时两条路径拒绝；注册并配置 dynamic_key 后，每节点 Mode2/Mode3 各三次取得后端 marker；错误密钥、v3 未授权目标、未知必需能力拒绝；撤销后全部节点拒绝。通过。 |
| 原三节点逐 Pod 升级 | 顺序 threshold-2、threshold-1、threshold-0，每次要求全部原节点 Ready；只删除指定 Pod，三份 PVC UID 不变。升级后重跑完整三节点业务通过。 |
| 成员接口 | 真实 Leader 返回三个 voter；错误管理员 Token 被拒绝。逐 Pod 升级后 Leader 从 ID 1 变为 ID 2。 |
| Operator 3→5 | 先持久化 ID 4、提交 learner，再增到四 Pod；Ready/追平后晋升，再为 ID 5 重复。观测最终 `[1,2,3,4,5]`、五 voter、五 Ready Pod，无 learner。通过。 |
| 新增节点业务 | 五个节点（包含 threshold-3/4）管理员凭据验证、注册/认证模式同步、Mode2/Mode3 后端响应、错误认证/目标/能力拒绝、撤销拒绝全部通过。 |
| 五节点动态 App | 修改 CR，由驻留 Operator 经 Leader CAS 和 Raft 落实；移除 IP backend 后五节点实际拒绝 v3 Target，恢复后五节点返回后端 marker。恢复原 App/CR，清理测试设备；不重启业务 Pod。通过。 |
| 五节点 Leader 重启 | 当前 Leader ID 2（threshold-1）单 Pod 重启；观察到新 Leader ID 3，commit/applied 均为 67；旧成员 Ready 恢复，原 PVC UID 不变。通过。 |
| Leader 重启后的业务 | 五节点完整设备注册/撤销、两条路径后端响应与错误认证/目标/能力拒绝重新验证，通过。 |
| 5→3 缩容 | 先 remove ID 5，观察已退役后减为四 Pod；再 remove ID 4，减为三 Pod。最终 `[1,2,3]`、三 voter、三 Ready；退役 `[4,5]`，threshold-3/4 已消失，五份 PVC UID 不变。通过。 |
| 保留卷再次 3→5 | status 采用 `[1,2,3,6,7]`，旧 ID 4/5 不复用，五份原 PVC UID 不变；五 voter、五 Ready，无 learner。通过。 |
| 扩容中重启 Operator | 第二次扩容处于四 Pod、ID 6 learner 阶段，删除一次已就绪 Operator Pod；ReplicaSet 重建后从 CR checkpoint 继续晋升 6、登记/创建/晋升 7，最终收敛。没有重复注册退役身份，没有重建 PVC。通过。 |
| 新身份的完整业务 | `[1,2,3,6,7]` 五节点重新执行注册/撤销、管理员凭据验证、两条数据面各三次后端响应和安全拒绝，通过。 |
| 最终恢复三节点 | remove 7、6 后逐 Pod 回到 `[1,2,3]`，Leader ID 3，三个 voter/Ready Pod；退役 `[4,5,6,7]`，五份 PVC UID 不变，threshold-3/4 不存在。通过。 |
| 收尾业务复验 | 恢复三节点后，成员查询显示 commit/applied=86；完整注册/撤销、Mode2/Mode3 后端响应和安全拒绝再次通过。最终独立测试设备已撤销。 |

## 本轮未覆盖

真实网络分区、并发压测、7/9 副本、多 Operator leader election、证书轮换不在本轮已验证能力内。此前本机/多进程极端场景报告不能改称为本轮 K8S 网络分区实测。Leader/Operator 故障注入是单 Pod 删除重建，不是宿主机断电或磁盘损坏。

## 最终保留现场

CR `threshold-system/threshold` generation=18，目标 replicas=3，status.membership.ids=`[1,2,3]`，驻留 Operator 的成员协调保持开启且单实例 Ready。Server 与 Operator 为下文的新固定镜像，三个业务 Pod 全部 Ready、当前容器重启计数为 0（测试采用 Pod 重建，不能据此说从未重启）；五份独立 PVC 保留，包括缩下去的两个卷。测试 App 声明已经移除、demo App 恢复原 backend，测试设备已撤销。没有重建 minikube、删除 PVC、改业务 Service 或关闭安全防护。

## 本轮发现并处理的问题

1. 初始 Secret 只有三个节点的叶子材料。由 VM 侧使用保留的 demo CA，为 threshold-3/4 增补八个键，未替换原材料、未上传 CA 私钥。公开 SAN 已核验，实际链/密钥匹配/EKU/有效期由扩容协调器强制检查。
2. 首版 Create(FieldManager) 留下的 Update 字段归属，与后续 Apply 冲突，真实镜像修改无法推进。这不是网络故障。新增 `legacySelfConflict`：仅当所有冲突字段明确属于本 Operator 的历史 Update 且带原 UID/RV 时允许一次迁移；外部管理者、RV 冲突、缺失证据均拒绝。单元、HTTP 请求级与竞态回归通过，真实模板镜像更新/副本增加已成功。
3. Docker Hub 推送/拉取遇到超时、EOF 和一次 401。未关闭安全防护或替换镜像；固定 digest 最终拉取成功。历史事件不作为当前健康失败证据。
4. 五节点首次业务探针在预期拒绝连接后，SPDY port-forward 关闭整条测试转发，后续 RPC 因本机端口消失而失败，该轮不计通过。测试工具增加同端口重建，不重发已发送业务；RPC 等待通道恢复，TCP 只在发送前重试连接。完整五节点重跑通过。

## 固定镜像

- Operator：`chengzhangpei/threshold-operator:20261009-control-v4`，digest `sha256:a6c4c2076dead5a76ee7707eea9773ef4856770fef132fd9914f31a50f618da2`。
- Server：`chengzhangpei/threshold-server:20261009-control-v2`，digest `sha256:5a700359e04fde693b3f3e98674e9add9cab0ea0287025cd05356be1538a20d8`。

Operator 参数包含 `-apply -runtime-credentials /etc/threshold-control -membership`，单实例 Recreate。已更新本项目 CRD 的 status schema 和命名空间最小 Role；Operator 无 Pod/PVC delete、Secret list/watch 权限。验收的单 Pod 重启使用外部管理员身份，不属于 Operator 权限。

当前仍是一次性 demo 凭据：Operator 管理员 Token 有效期 24 小时，不自动续期；原叶子证书在 10 月 15 日、新增叶子证书在 10 月 16 日到期。后续继续实测前应检查并按现有约定更新凭据，不能把这套临时材料当成长期部署配置。

## 可复现入口与 Review 路径

从 `operator/` 目录运行，kubeconfig 指向自己的受保护路径，管理员凭据不写入示例命令或报告。先阅读代码理解显式副作用，再执行 `cmd/scalingcheck` 的 `-install-scaling-contract`、`-upgrade-operator`、`-roll-ordinal`、`-enable-membership`、`-replicas` 或 `-restart-leader`。这些不是全自动生产升级工具；不支持随意接管异域资源。

1. `cmd/scalingcheck/main.go`、`upgrade.go`、`install.go`：前置核验、原 UID/RV、逐 Pod 升级及契约安装。
2. `membership.go`、`fault.go`：真实 Leader 查询、CR 声明、逐阶段观察、持久卷身份以及显式故障注入。
3. `cmd/livecheck/main.go` → 主项目 `scripts/k8s_acceptance.go`：API 转发、真实 SOCKS5/v3、注册与撤销；敏感输入只在内存/stdin。
4. `cmd/runtimecheck/main.go`：环境变量 `THRESHOLD_OPERATOR_TEST_IMAGE=existing` 测试现有驻留 Operator，绝不另跑本地策略控制器。
5. `internal/resources/ensure.go` → `legacy_apply.go` → `legacy_apply_test.go`：旧字段接续与外部所有权拒绝。
6. 原扩缩容主干继续按 `SCALING_REVIEW.md` 的顺序阅读：controller → lifecycle.Plan/Reconcile → runtimepolicy gRPC → Writer → Server GetMembership/ChangeMember。

本机完整 Operator `go test -race ./...`、`go vet ./...` 已通过；新增旧字段迁移还有 HTTP wire 回归。它们补充真实验收，不能替代真实验收。
