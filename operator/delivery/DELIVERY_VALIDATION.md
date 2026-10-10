# 云原生交付包本地验证记录（2026-10-09）

　　验证对象是新增交付目录与脚本，不是重新初始化已有 minikube。最新真实业务/扩缩容证据见 SCALING_ACCEPTANCE_20261009.md；本记录不把本地 mock 当成 API Server 验收，也不声称新用户环境已经完成部署。

| 检查 | 结果与证据 |
| --- | --- |
| Bash 语法 | 三份交付脚本 bash -n 通过 |
| 新装材料 | 独立新目录生成三节点；相同目录再次 new 拒绝，不覆盖原材料 |
| 后续扩展 | 同一目录依次 extend 到 5/7/9；原 CA、原叶子、两个随机密钥的 SHA256 均不变 |
| 密钥与证书 | 九个 ordinal 共 18 份叶子/私钥对匹配，18 个公钥互不相同；链验证、server/peer EKU、业务 localhost/Service SAN 检查通过 |
| 创建 Secret | 本地 kubectl 替身接收三节点 14 个 TLS 键和两个用途密钥；拒绝重复创建，不上传 CA 私钥 |
| 追加 Secret | 5/7/9 增补后分别为 22/30/38 个 TLS 键；旧值保持不变；重复操作不改变对象；resourceVersion 冲突、旧叶子/根不一致均拒绝且不改对象 |
| YAML/启动布局 | 实际包的九个 YAML 文件可解析；05 不引用控制 Token，07 启用策略和成员协调；固定镜像 digest 正确，Operator 保持单实例 |
| Server 配置兼容 | 使用真实资源生成器派生 3/5/7/9 配置，再经主项目 ParseServerConfig 解析；检查 Raft ID、Join、TLS 传输边界和监听布局 |
| Operator 回归 | go test -race ./... -count=1 -timeout 180s 通过；go vet ./... 通过 |
| Linux adminctl | ELF x86-64 静态程序，WSL 可启动并输出 CLI 帮助；帮助入口退出码 1 是现有 CLI 行为，未执行真实管理写操作 |
| ZIP 校验 | 实际解压，逐文件对照 SHA256SUMS、清点无额外文件；没有打入 kubeconfig、Token 文件或私钥文件/PEM |

　　维护者复现：WSL/Linux 下运行 operator/delivery/test_scripts.py（Python 3 + Bash + OpenSSL 3）；其 kubectl 是临时本地替身，不访问真实集群。设置 THRESHOLD_DELIVERY_ROOT 为解压包绝对路径，在 operator 模块执行 go test ./internal/contract -run TestDeliveryBundle -v；再执行全量 race 和 vet。该测试新增主项目配置解析器的测试依赖 bbolt，并不引入新的 Operator 运行行为。

　　仍需使用者在目标环境验证镜像拉取、StorageClass 供卷、证书挂载权限、真实业务客户端、网络故障和日常备份恢复。7/9 通过的是脚本/配置检查，不是同等级真实九节点业务验收。可选 nginx 后端清单完成 YAML 检查；新的首次安装流程尚未在全新 Kubernetes 集群重跑。无自动 Token/证书续期、自动滚动升级、Operator 多实例选主或 Helm。
