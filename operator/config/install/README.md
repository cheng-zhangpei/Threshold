# Threshold Operator 首次安装验证包

本包只安装单实例 observe-only Operator，不提交 ThresholdCluster，不启动业务 Server，不开启资源协调写入，不做 Raft 成员调整。无需源码、Go、Docker 构建环境；虚拟机需要 kubectl、集群安装权限和镜像拉取能力。

文件顺序：00-namespace.yaml、01-crd.yaml、02-rbac.yaml、03-operator-observe.yaml。SHA256SUMS.txt 是包内文件的传输完整性清单，不是签名；解压后在包目录运行 `sha256sum -c SHA256SUMS.txt`。源码中的对应文件位于 operator/config/，打包时复制，不重新生成 CRD 或扩大权限。

## 安装前

确认当前 context 是预期 minikube，API /readyz 返回 ok，节点 Ready 且为 linux/amd64。核对 threshold-system 中的已有资源及集群中的 thresholdclusters.threshold.io CRD；如同名资源属于其他部署或已有 CRD 与本包不一致，先报告，不盲目覆盖。

```bash
kubectl config current-context
kubectl get --raw=/readyz
kubectl get nodes -o wide
kubectl get namespace threshold-system
kubectl get crd thresholdclusters.threshold.io
```

最后两条在首次部署时 NotFound 属预期；其他错误需查明。不要把 kubeconfig、Token、Secret 或私钥输出到聊天。

## 安装

确认预期 context 后显式使用 --context=minikube，避免中途切换 context 后误写别的集群。下面命令在解压包目录运行：

```bash
kubectl --context=minikube apply -f 00-namespace.yaml
kubectl --context=minikube apply -f 01-crd.yaml
kubectl --context=minikube wait --for=condition=Established crd/thresholdclusters.threshold.io --timeout=60s
kubectl --context=minikube apply -f 02-rbac.yaml
kubectl --context=minikube apply --dry-run=server -f 03-operator-observe.yaml
kubectl --context=minikube apply -f 03-operator-observe.yaml
kubectl --context=minikube -n threshold-system rollout status deployment/threshold-operator --timeout=180s
kubectl --context=minikube -n threshold-system get pods -l app.kubernetes.io/name=threshold-operator -o wide
kubectl --context=minikube -n threshold-system logs deployment/threshold-operator --tail=100
```

不要因为镜像下载慢就改 TLS 校验或关闭系统安全防护。镜像为固定 digest 的 linux/amd64 镜像；私有仓库或匿名拉取限额问题需单独配置拉取身份，不复制管理员 kubeconfig 进容器。

## 验收

日志应出现 `starting: namespace=threshold-system mode=observe-only` 和 `cache synced: namespace=threshold-system mode=observe-only`。Deployment Available/Pod Ready 本身不是 informer 同步成功证明，因为程序尚未提供 readiness 接口。观察模式不应出现 `resources ensured`，也不应由该 Operator 创建任何业务 StatefulSet。

```bash
kubectl --context=minikube auth can-i list thresholdclusters.threshold.io -n threshold-system --as=system:serviceaccount:threshold-system:threshold-operator
kubectl --context=minikube auth can-i watch thresholdclusters.threshold.io -n threshold-system --as=system:serviceaccount:threshold-system:threshold-operator
kubectl --context=minikube auth can-i get secrets -n threshold-system --as=system:serviceaccount:threshold-system:threshold-operator
kubectl --context=minikube auth can-i delete pods -n threshold-system --as=system:serviceaccount:threshold-system:threshold-operator
kubectl --context=minikube -n threshold-system get thresholdclusters,statefulsets
```

前两项预期 yes，随后两项预期 no（no 时命令可能返回非零，属于预期检查结果）。执行 `--as` 的安装者需要 impersonate 权限；若检查被拒绝，报告检查者权限不足，不据此推断 SA 不具备 list/watch 权限。RBAC 中的写权限预留给已有 -apply 路径，但本次进程未启用该路径；不要自行添加 -apply。

## 失败时返回

返回节点健康、部署 YAML 路径、Pod 状态、脱敏日志和实际创建的资源。ImagePullBackOff 先查拉取事件；Forbidden 核对 SA/RoleBinding；CrashLoopBackOff 查看上一轮日志；容器 Running 但未 cache synced 检查 CRD/list/watch 与 API 网络。可以读取本次 Operator 的 describe/events，但不得输出其他应用凭据或 Secret 内容。不要删除 namespace、CRD、PVC 或重装 minikube 来绕过问题。

完成后停在 observe-only 验证阶段。后续经用户确认，再准备业务配置、证书和密钥 Secret、真实测试后端，启动三节点并验证 Raft 与 Mode2/Mode3。
