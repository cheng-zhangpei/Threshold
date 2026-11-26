# Threshold Operator 部署交付包

[当前源码中文使用指南](../../doc/USAGE.zh-CN.md) · [English guide](../../doc/USAGE.en.md)

**注意：**本目录主要保留以下历史镜像交付约定，不代表最新 main 的镜像包。2026-11 新增的 Informer 缓存和成员版本 CAS 尚未形成新版 K8S 验收发行；`build.ps1` 固定历史镜像且读取本地 adminctl 缓存，重新打包前必须核对二进制、镜像与 RPC 版本一致。Git 源码目录不包含打包时派生的全部编号 manifests；不要直接把包内路径当作源码路径。

版本：20261009-control-v4；Server：20261009-control-v2；目标平台 linux/amd64。

这是分阶段 kubectl 部署包，不依赖 Helm。主入口为 **CLOUD_NATIVE_ADMIN_GUIDE.md**（架构、日常运维、扩缩容、调优与 Operator 原理），安装命令与字段详解在 **CONFIG_GUIDE.md**。不能对 manifests/ 整目录一次 apply：05 是首次资源创建模式，07 是管理员就绪后的成员/策略协调模式，会修改同一个 Operator Deployment。

包中包含公开清单、配置说明、仅本地生成 demo 材料的脚本、Linux adminctl、验收报告与 SHA256SUMS.txt。**不包含 kubeconfig、现有集群证书/私钥、Token、密码或主密钥**；镜像通过固定 digest 获取，不在 ZIP 中打包。

真实集群与交付包本地检查分开记录在 reports/SCALING_ACCEPTANCE_20261009.md 和 reports/DELIVERY_VALIDATION.md。部署需要业务客户端时另行交付对应平台客户端，本包的 adminctl 是管理员工具。

当前完成：三/五成员逐 Pod 扩缩容、动态 App、设备共识、Leader 重启恢复、Operator 中途重启恢复。真实 3→5→3→5→3 已在单节点 minikube 通过。当前未完成：Helm、Operator 多实例选主、自动证书/Token 轮换、自动滚动升级、跨宿主机分区/生产压测。7/9 是代码支持的目标值，未做同等级真实集群验收。

已有集群不能把“新装流程”重跑一遍：不要重签覆盖 CA、初始化管理员、重建 CR 或直接复用异域 PVC。先阅读指南的维护章节。
