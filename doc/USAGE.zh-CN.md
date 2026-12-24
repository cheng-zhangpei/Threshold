# Threshold 中文使用指南

[项目首页](../README.md) · [English](USAGE.en.md)

本文面向部署者与管理员，区分当前源码部署和历史镜像复现。所有操作仅用于你有权限管理的测试环境；命令不是自动修复已有集群的脚本。

## 选择版本

| 路线 | 适用范围 |
| --- | --- |
| 历史镜像配套使用 | Server `20261009-control-v2` + Operator `20261009-control-v4`；证据见[历史验收](../operator/SCALING_ACCEPTANCE_20261009.md) |
| 当前源码配套构建 | 包含 Informer 缓存和成员版本校验；使用同一源码版本构建 Server、adminctl、Operator，再做独立集群验收 |

不要把当前源码的 adminctl 打包到旧 Server 交付包中。新成员 RPC 要求显式 `expected_conf_version`，旧客户端会被拒绝；新版客户端遇到不返回版本的旧 Leader 也会拒绝继续。升级已有集群时暂停成员运维，先升级所有 Server，再升级客户端和 Operator；不在混合版本期间扩缩容。

旧 `operator/delivery/build.ps1` 固定引用历史镜像，并从本机缓存复制 adminctl，不能不经核对就用它生成“当前版本”的交付包。仓库内 `config/`、`delivery/` 的相对路径也不同：完整编号 manifests 是打包后生成的，不是 Git 克隆后就全部存在。

## 镜像使用

历史验收配套的固定引用：

```bash
docker pull chengzhangpei/threshold-server@sha256:5a700359e04fde693b3f3e98674e9add9cab0ea0287025cd05356be1538a20d8
docker pull chengzhangpei/threshold-operator@sha256:a6c4c2076dead5a76ee7707eea9773ef4856770fef132fd9914f31a50f618da2
docker run --rm chengzhangpei/threshold-server:20261009-control-v2 -h
docker run --rm chengzhangpei/threshold-operator:20261009-control-v4 -h
```

`-h` 仅证明程序可执行，不表示证书、Raft 或业务已就绪。公开仓库拉取通常不需要登录；限流或访问策略可能另需认证。Docker Hub 页面显示的 Inactive 不作为服务健康或镜像已删除的证据。

Server 镜像包括 Server 与 adminctl，不包括 SOCKS5 客户端、Linux Hook 或已有部署材料。两个镜像为 Linux/amd64、UID/GID `10001:10001`，运行层不依赖 shell。

## 编译与本机使用

仓库根目录：

```bash
mkdir -p bin
go build -o bin/threshold-server ./cmd/server
go build -o bin/adminctl ./cmd/adminctl
go build -o bin/threshold-client ./cmd/client
go build -o bin/threshold-navigator ./cmd/threshold-navigator
(cd operator && go build -o ../bin/threshold-controlplane ./cmd/controlplane)
go build -o bin/threshold-semantic-plugin ./cmd/semantic-plugin
(cd operator && go build -o ../bin/threshold-operator ./cmd/operator)
```

Windows 本机程序可使用 `.exe` 后缀；Hook 必须在 Linux/WSL 编译。不要混用 Windows 与 Linux 二进制。

Server 启动前必须准备：

1. 完整 Server YAML，监听地址、后端地址和路径适合实际运行环境。`config/server.yaml` 与 `config/server_raft.example.yaml` 只作参考。
2. TLS CA/叶子材料，证书 SAN 匹配实际连接名称；动态密钥认证也不代表可以省略 TLS 服务端验证。
3. 设备认证所需 `THRESHOLD_MASTER_SECRET`；集群另需独立的 `THRESHOLD_RAFT_SECRET`。通过受保护环境或 Secret 提供，不写在公开 YAML。
4. 每实例独立、权限正确的 data/log 目录。数据和相对路径从进程工作目录解析，不能多个实例共享 BoltDB/WAL。
5. 真实可达且已在 App 中声明的 backend；容器中的 localhost 不是宿主机。

在你准备好的工作目录启动，配置文件使用绝对路径：

```bash
/absolute/path/to/bin/threshold-server -config /absolute/path/to/server.yaml
```

首次管理员初始化、设备登记和 TLS 的逐项操作见[部署配置指南](../operator/delivery/CONFIG_GUIDE.md)。单机应关闭 distributed；已有管理员不要重复 init，更不能为排错删除数据库或重签覆盖 CA。

### 客户端怎么接入

**Mode2：**编辑 `client/configs/clients.yaml` 的副本，设置 `proxy.server_addr`、设备事实、SOCKS5 监听地址，以及与 Server 匹配的认证。默认样例未启用 dynamic_key，不能直接拿它对接动态认证部署。命令从已准备好 `log/` 和 TLS 材料的客户端工作目录执行：

```bash
/absolute/path/to/bin/threshold-client -config /absolute/path/to/clients.yaml
# 1080 和后端地址应与实际配置一致；保留业务自己的 TLS 校验。
curl --socks5-hostname 127.0.0.1:1080 http://YOUR_AUTHORIZED_BACKEND:PORT/
```

管理员要先登记客户端的 UUID/OS/IP 等匹配事实，并设置所需认证模式。认证成功不意味着目标被授权；Target 必须匹配受控 App/backend。

**Mode3：**使用 `libthreshold/` 构建 Linux 动态库，通过 LD_PRELOAD 接入应用。Hook 代理的是 TCP，v3 是握手与能力协商，Stream V1 是传输能力；不把一个 Chunk 当作一次业务操作。现有[端到端脚本](../scripts/e2e_mode3_stream_v1.sh)是可执行参考，要求 Linux、CMake、C 编译器、OpenSSL 开发库、Python3、redis-server，且 `bin/server-linux` 和 `bin/adminctl-linux` 已构建。它会创建临时配置、材料和测试进程，不是生产启动脚本；其固定端口须空闲。

### Linux 透明代理：选择发现入口

[架构图](Threshold-控制面复盘.md)中的客户端使用独立的本地代理，不要求应用加载动态库。先在 Linux 编译，预览规则（不修改系统）：

```bash
go build -o bin/threshold-transparent ./cmd/threshold-transparent
scope=client/intercept/iptables/scope.example.yaml
./bin/threshold-transparent -scope "$scope" -rules preview
```

复制并核对范围文件中的应用 UID、目标端口和代理端口。以下参数三选一：

| 用途 | 参数示例 |
| --- | --- |
| 固定网关 | `-gateway 127.0.0.1:8443 -server-name gateway.example.test` |
| 固定控制面，集群内选址 | `-discovery cp.example.test:9443 -server-name gateway.example.test` |
| 跨集群分配 | `-navigator nav.example.test:9445` |

以下示例使用第三种。先按 [Navigator 指南](../navigator/README.md) 配好目录和证书；设备证书 CN 为 UUID，授权目标要与拦截范围一致。根证书包要覆盖引导、发现和网关服务。

```bash
./bin/threshold-transparent -scope "$scope" -navigator nav.example.test:9445 \
  -discovery-protocol delta-ads -gateway-policy resource-p2c \
  -ca roots.pem -cert device.crt -key device.key
```

默认发现协议是全量 Watch，Delta ADS 只发送资源变化。确认分配成功、能解析并访问网关地址后，再按 [iptables 指南](../client/intercept/iptables/README.md) 安装规则。用匹配 UID 的应用请求获准目标并核对后端响应，结束时先撤规则再停代理。Navigator 根路径是管理员只读监控页，不能用普通设备证书打开。

## 当前源码的 Kubernetes 部署

本节是在源码目录执行的分阶段流程，不是本轮已经在 VM 验收过的命令。首次建议固定名称 `threshold-system/threshold`；换名须同步证书、Service DNS、引用和 Token 目录。

### 1. 先构建匹配镜像

Linux Docker daemon 可用，在仓库根目录：

```bash
docker build -t threshold-server:local .
docker build -f operator/Dockerfile -t threshold-operator:local .
# 仅 minikube：在能访问该 minikube 的环境导入镜像。
minikube image load threshold-server:local
minikube image load threshold-operator:local
export SERVER_IMAGE=threshold-server:local
export OPERATOR_IMAGE=threshold-operator:local
```

真实多节点集群应将同一源码构建的镜像发布到自己的仓库并使用固定 digest，替换以上两个变量。本地 Docker 有镜像不代表 Kubernetes 节点运行时也有；示例不为多个节点自动导入。

### 2. 安装类型、权限与依赖

先检查 kubeconfig context、API 就绪、Node Ready、存储供卷和节点镜像访问。需要 Bash、kubectl、OpenSSL 3.x；`standard` StorageClass 不存在时，修改后续 CR 存储类。每成员有独立 PVC，禁止共享数据库目录。

```bash
kubectl apply -f operator/config/install/namespace.yaml
kubectl apply -f operator/config/crd/threshold.io_thresholdclusters.yaml
kubectl wait --for=condition=Established crd/thresholdclusters.threshold.io --timeout=60s
kubectl apply -f operator/config/rbac/operator.yaml
bash operator/delivery/scripts/generate-demo-materials.sh .private/demo 5
bash operator/delivery/scripts/create-demo-secrets.sh .private/demo 5
kubectl apply -f operator/delivery/manifests/04-demo-backend.yaml
kubectl -n threshold-system rollout status deployment/threshold-demo-backend --timeout=180s
kubectl apply -f operator/config/demo/bootstrap-configmap.yaml
```

脚本会生成本地测试 CA、叶子材料和两个用途不同的密钥，不覆盖已有目录/Secret。不要提交 `.private/`，CA 私钥不上传到集群。模板含 demo backend DNS；若客户端 Target 使用 Service ClusterIP，需读取本环境的 ClusterIP 并明确加入受控 backend，不照抄旧测试 IP。

### 3. 先用资源模式启动三节点

```bash
kubectl set image --local -f operator/delivery/manifests/05-operator-bootstrap.yaml \
  operator="$OPERATOR_IMAGE" -o yaml | kubectl apply -f -
kubectl -n threshold-system rollout status deployment/threshold-operator --timeout=180s
kubectl -n threshold-system logs deployment/threshold-operator --tail=40
# 确认日志 cache synced；以下替换样例中唯一的 spec.image。
sed "s|^  image:.*|  image: $SERVER_IMAGE|" operator/config/samples/thresholdcluster.yaml | kubectl apply -f -
kubectl -n threshold-system rollout status statefulset/threshold --timeout=300s
kubectl -n threshold-system get pods,pvc,svc
```

这是同一个单实例 Operator 的 `-apply` 模式，先形成集群，才能初始化管理员并提供控制面 Token。这里不启用成员扩缩容。当前没有 Operator leader election，不能把 Operator 自身扩到多副本。

### 4. 初始化管理员，再开启成员管理

依照[配置指南 2.4](../operator/delivery/CONFIG_GUIDE.md#24-找到-leader初始化管理员并准备-token)逐 Pod 查询 `adminctl cluster status`，选 `id == leader` 的节点。向这个 Pod 临时 port-forward，而不是永远认定 threshold-0 是 Leader。

使用本次生成的业务 CA、与 Server 配套构建的 adminctl；原指南的包内 bin/adminctl 路径须替换为你本次编译的程序，不需要运行历史打包脚本。示例 demo 证书包含 localhost SAN，可使用 `localhost:15051`。adminctl 从当前工作目录读 `data/ca/ca.crt`，login 写入 `data/admin.token`。首次 init 需要启动日志中的一次性口令；已有账户只 login。密码不要留在命令历史，注意当前 CLI 参数也可能被本机进程列表看到。

把本地受保护的 CA/Token 文件创建为 `threshold-operator-control` Secret，具体命令及 TTL 见上述指南；Token 不自动续期。准备好该 Secret 后执行：

```bash
kubectl set image --local -f operator/config/install/deployment-runtime.yaml \
  operator="$OPERATOR_IMAGE" -o yaml | kubectl apply -f -
kubectl -n threshold-system patch deployment threshold-operator --type=json \
  -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"-membership"},{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"-publish-endpoints"}]'
kubectl -n threshold-system rollout status deployment/threshold-operator --timeout=180s
kubectl -n threshold-system logs deployment/threshold-operator --tail=50
```

它仍然是同一个 Operator：现在启用资源写入、管理凭据和逐成员协调。不要在此后重新 apply 不带 `-membership` 的旧部署文件。新版本要求成员 RPC 的预期版本；冲突后重新观察，不改变 CR 目标。

### 可选：启用集群发现与负载采集

上一步同时打开 `-publish-endpoints`。只部署静态入口可省略该参数。先确认 CR 已发布可服务的 voter，再按[控制面部署指南](../controlplane/README.md)安装独立的控制面部署控制器、只读身份和 TLS 材料，设置 `spec.controlPlane.image`、`tlsSecretName`、`observeLoad: true`。需要在线管理时再启用 `management`。

```bash
kubectl -n threshold-system get thresholdcluster threshold -o jsonpath='{.status.membership.endpoints}'
kubectl -n threshold-system get deployment,service threshold-control
```

9443 提供 Watch/Delta ADS；9444 是可选管理口。集群外客户端需要实际可达的发现地址和每个成员的业务地址。仅转发控制面端口不能让外部客户端访问 Pod DNS。

### 5. 扩缩容与热更新

先确认现有成员健康、证书已覆盖新增 Pod、Token 有效。一次只提交一个目标，等待验收完成：

```bash
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":5}}'
kubectl -n threshold-system get pods,pvc
kubectl -n threshold-system get thresholdcluster threshold -o jsonpath='{.status.membership.ids}'
# 确认 5 个 voter、无 learner，并完成逐节点业务验证，再缩回 3。
kubectl -n threshold-system patch thresholdcluster threshold --type=merge -p '{"spec":{"replicas":3}}'
```

不要直接 scale StatefulSet、删 Pod 或用 HPA 代替成员流程。扩容顺序为登记 learner、增加 Pod、等待 Ready/追平、请求晋升；缩容时如目标是 Leader 则先转移领导权，再移除成员，再减 Pod，保留 PVC。3/5 有历史实测；7/9 尚无同级验收。

动态 App 示例：

```bash
kubectl -n threshold-system patch thresholdcluster threshold --type=merge \
  --patch-file=operator/delivery/manifests/08-runtime-app.example.yaml
```

先把示例 App 改成自己的配置。`runtime.apps` 是明确托管的集合：省略一个 ID 不表示删除，删除用 `state: absent`；merge patch 会整体替换数组。不要用 CR 和 adminctl 争管同一个 App。改公共 ConfigMap 只改变启动配置，不等于热更新；运行 App 通过管理 gRPC、版本检查、Raft 和本机 Runtime 发布生效，最终需验证实际业务。

## 验证与排障

| 现象 | 首先核对 |
| --- | --- |
| Operator cache sync failed / Forbidden | 新版 Role 是否已有子资源 list/watch；CRD 是否 Established；不要仅看容器 Running |
| Pending 不前进 | 日志具体等待阶段、Pod Ready、Leader 成员角色/Match、证书、Token、PVC 归属 |
| conf_version_conflict | 正常竞争会重新读取后决策；持续发生时检查是否有第二个管理者，别跳过 CAS |
| 不支持成员版本 / 缺 expected 版本 | Server、Operator、adminctl 是否成套；不回退无版本成员写入 |
| ImagePullBackOff | 节点运行时的仓库连通、认证、架构、实际 digest，不只看操作端 docker images |
| Pod Ready 但请求拒绝 | 设备登记/认证、目标是否被声明、配置是否发布、画像和插件拒绝原因 |
| CrashLoopBackOff | kubelet 退出原因、日志、内存、证书、配置、磁盘；不自动删除 Raft 成员或清卷 |
| ConfigMap/Secret 改了进程没变化 | 启动参数、env、subPath 与热更新接口是不同机制；证书轮换需要受控流程 |

业务 Service 的 NodePort 用 `kubectl get svc` 查询；Docker 驱动 minikube 的节点地址未必能从宿主机外直达，必要时配置受控入口或临时 port-forward。API Server 可达不等于业务端口可达。

删除 CR 不是有序退役/数据清除工具；ownerReferences 可回收子资源，PVC 默认保留，预先创建的 Secret 不由此自动删除。不要对已有数据做未经设计的重新初始化。

更多依据：[成员协调与版本机制](../operator/SCALING_REVIEW.md)、[历史集群验收](../operator/SCALING_ACCEPTANCE_20261009.md)、[Agent 插件开发](Agent语义插件平台-接口开发与配置指南.md)。
