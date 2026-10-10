# Operator 动态 App 配置：设计、实际验证与代码 Review（2026-10-09）

最新状态：Operator v3 已实际部署，驻留 informer/controller 的三节点动态 App 收窄/恢复验收通过，详见 RELEASE_20261009.md。下文本机控制循环验证是较早的一轮，保留其环境区别。

## 本次完成范围

本次把 ThresholdCluster 的 `spec.runtime.apps` 接到已有网关 gRPC 控制面。Operator 不直接改 Server 的 BoltDB，不靠改 ConfigMap/重启 Pod 来发布安全姿态。本报告的真实验收保持三个副本；后续新增成员协调及独立验证边界见 SCALING_REVIEW.md。

已在真实 minikube 上验证完整闭环：修改 CR 后由真实 informer 入队，控制循环找到 Leader，按配置版本号调用 UpsertApp；三个真实 Server 均拒绝被移除的目标。再次修改 CR 恢复目标后，三个 Server 都返回后端的 HTTP 200 和 `threshold-demo-backend-ok`。测试结束恢复原 App/CR 并撤销临时设备。

这次的新策略控制循环运行在本机，通过 Kubernetes 端口转发访问 Pod；复用了生产控制循环和策略协调器。集群里原 Operator 镜像没有升级，现有工作负载协调由原实例继续承担。本次证明动态控制代码与真实集群配合可用，不声称新镜像已经在集群驻留运行。只更新了 CRD 的 runtime schema；未更新 Server 镜像、重启 Pod、删除/重建卷。

## 声明怎么写

```yaml
spec:
  # 原有 image/configMapName/tlsSecretName/credentialsSecretName/storage 保持不变
  runtime:
    apps:
      - id: demo
        state: present
        domains: [demo.internal]
        paths: ['/']
        backends: ['backend.example:8080']
        # 可选 subnet、lbPolicy；不在本版接管连接池参数
```

`present` 表示该 ID 的路由字段应持续靠近声明。列表不是全量替换：未列出的 App 不修改，从列表移除某 ID 表示停止管理，不等于删除。明确删除要声明 `id: ...` 与 `state: absent`，不能同时附带路由字段。

字段范围包括 ID、域名、路径、后端、Subnet、LBPolicy。它们不是字段级 patch：present 声明的这些路由字段是该 App 的完整期望值，省略可选项意味着清空对应路由字段。Pool 不在本版范围，更新已有 App 时保留其 Pool。删除整 App 则连同该 App 配置删除。Server 仍执行自己的完整配置校验，拒绝后端/域名冲突或非法配置。

已有会话不承诺因 App 更新立即中断；验收针对新连接。运行中的 Raft 配置为权威，Pod 重启仍从已提交状态恢复，不能把旧启动 ConfigMap 当作覆盖已提交配置的指令。网络端口、TLS 密钥、存储路径、Raft 成员和画像/插件配置不由本次 App 声明管理。

## 启用方式与凭据边界

默认行为保持不变：未指定动态凭据参数，不启用策略写入。显式启动参数如下：

```text
threshold-operator -in-cluster -namespace threshold-system -apply -runtime-credentials /etc/threshold-control
```

`-apply` 管 Kubernetes 子资源；`-runtime-credentials` 管网关 App。可以只给后者，运行一个仅管理策略的本地学习/验收控制循环。不能让两个实例同时管理同一批 App；当前仍没有 Operator leader election。

文件布局：

```text
/etc/threshold-control/threshold-system/threshold/ca.crt
/etc/threshold-control/threshold-system/threshold/token
```

`ca.crt` 是业务公共 CA，`token` 是已在 Threshold 控制面登录得到的管理员 Token。正式驻留时用只读 Secret 卷挂载这两个文件，不放进 CR/镜像/Git。Operator 每轮重新读文件，支持文件更新；本次没有自动签发/续期 Token。到期或权限错误会返回失败并重试，不使用明文/匿名回退。App 协调本身不读取 Kubernetes Secret；后续成员协调为扩容证书预检查增加了 Secret get，仍不授予 list/watch。

通过 `<cluster>-N.<cluster>-peer.<namespace>.svc.cluster.local:50051` 逐 Pod 查询 GetStatus；证书校验名称使用 `<cluster>-client.<namespace>.svc.cluster.local`，匹配当前业务证书 SAN。只有验证 TLS 且报告自己为 Leader 的节点接收管理员 Token。GetStatus 本身不是强一致性保证；真正写入仍须通过 Server 的认证、版本校验和 Raft 提交。Leader 变化后当前请求可能失败，下一轮重新发现，不给客户端静默降级。

源码构建因复用主项目唯一 pb 协议而使用仓库根目录上下文：

```bash
docker build -f operator/Dockerfile -t chengzhangpei/threshold-operator:dev-runtime .
```

`operator/Dockerfile.dockerignore` 白名单仅允许模块和协议源码进入 builder，运行镜像仍仅包含静态 Operator 与公共系统 CA。旧镜像 digest 没有动态功能；部署新版本和凭据挂载需要后续单独完成。

## 回来后顺着这几个文件 Review

1. `config/crd/threshold.io_thresholdclusters.yaml`：先看新增 runtime.apps，只理解用户能声明什么；副本数仍只能 3。
2. `cmd/operator/main.go`：两个独立开关如何组装资源 Writer 和 RuntimeReconciler；为什么不默认启用安全策略写入。
3. `internal/controller/controller.go`：CR 事件只存 key；从 informer 拿当前副本，Ensure 子资源后再协调运行中策略；仅策略模式不 Ensure 工作负载。失败退避，成功每 30 秒复查漂移。
4. `internal/runtimepolicy/reconcile.go` 的 Desired：声明、校验、删除语义；为什么不把没写进列表的 App 删除。
5. `internal/runtimepolicy/grpc.go` 的 Connect：每轮加载凭据、逐节点发现 Leader、TLS 校验、只向 Leader 发送 Token、关闭不用的连接。
6. `internal/runtimepolicy/reconcile.go` 的 Reconcile：读当前列表/版本、跳过相同配置、保留 Pool、再次检查父 CR、CAS Upsert/Delete、失败后重新读状态。这里是动态配置的核心。
7. 网关原有 `server/grpc/handler.go` 的 UpsertApp/DeleteApp，再到 `server/controlplane` 的 RuntimeConfigManager 和 Cluster：Operator 只把期望送进去，网关负责校验、共识和 Runtime 发布。
8. `cmd/runtimecheck/main.go`：它不是生产 main，而是把真实 informer 路径与三节点访问结果连接起来的验收器。

每次讲一个方法，先说输入/输出/副作用，再看主体代码；不需要一次把 client-go 和 Raft 全部展开。

## 并发、幂等与限制

当前 Runtime 的版本号是整份配置版本，不是 Kubernetes resourceVersion，也不是单个 App 的版本。每项 App 变更前读取当前版本，使用 expected_version 提交；CAS 失败不 Force，下轮重读。相同配置不重复提交，nil/空列表视作相等。管理员在外面改变同一托管 App 后，Operator 下一轮可能按 CR 恢复声明：这是托管的期望状态语义，不是每次人工修改都永久保留。

Kubernetes 与 Raft 不是一个事务。写入前再次读父 CR 的 UID/generation 可以拒绝已知过期声明，但检查后仍有竞争窗口；后续 reconcile 收敛。多 App 更新也不是事务：先成功的项保留，后续失败项重试。尚无 CR status/conditions，成功日志不代替三节点业务验收；节点短暂落后期间是否服务由网关 strict/relaxed 安全模式决定。

本次本地测试覆盖声明校验、重复 ID、未启用不连接、幂等、只改托管 ID、显式删除、冲突重试、Pool 保留、父 CR 并发变化、真实 TLS 下选择 Leader、重新读取 Token、无效 CA 拒绝。真实集群验证范围是一个 App 的新连接允许→拒绝→允许，不额外声称已验证动态多 App 原子性、扩缩容、配置期间故障注入、驻留镜像升级或自动 Token 轮换。

本次全量 `go test -race ./... -timeout 120s` 与 `go vet ./...` 通过。真实动态验收器退出码 0；随后只读复核三个业务 Pod 仍 Ready/零重启、六个 live/ready 请求全部 200、三个原 PVC Bound，后端响应正确。

本地 demo 重跑入口（请只在接受暂时修改 demo 范围的环境中执行）：

```text
cd operator
go build -o ../.cache/k8s-runtimecheck.exe ./cmd/runtimecheck
go run ./cmd/livecheck -kubeconfig ../.local/k8s/minikube-vm/kubeconfig.yaml -probe ../.cache/k8s-runtimecheck.exe -acceptance
```

这里假定前序验收已生成本地 demo 管理员身份文件，并且后端仍为 10.105.117.247:8080。测试是特定 demo 的验收器，不是通用生产修改工具。临时目录只保存短期测试 Token 和公共 CA，退出时删除；不输出 Token/密码/主密钥，不导出私钥。
