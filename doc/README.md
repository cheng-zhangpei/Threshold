# Threshold 文档

第一次使用从[中文部署指南](USAGE.zh-CN.md)或 [English guide](USAGE.en.md) 开始。想先看设计，打开[架构图解](Threshold-控制面复盘.md)，六张图按一次新连接的决策顺序排列。

| 任务 | 文档 |
| --- | --- |
| 透明接管指定进程 | [本地代理与规则管理](../client/intercept/iptables/README.md) |
| 选择集群、查看节点负载 | [Navigator](../navigator/README.md) · [Dashboard](../dashboard/README.md) |
| 分发端点、采集负载、在线变更 | [控制面与 Delta ADS](../controlplane/README.md) |
| 管理集群、处理缩容和恢复 | [Operator](../operator/README.md) · [成员协调](../operator/SCALING_REVIEW.md) |
| 管理身份与准入 | [管理员操作](管理员文档.md) · [严格与宽松模式](集群安全模式-严格与宽松.md) |
| 扩展安全处理 | [Runtime 插件](runtime_plugin_development_guide.md) · [Agent 协议与策略](Agent协议插件与组合Policy-设计配置及验收.md) · [语义插件](Agent语义插件平台-接口开发与配置指南.md) |

## 专题参考

[Mode2 认证设计](Mode2动态密钥与gRPC单向TLS改造.md) · [单机画像](Portrait画像引擎单机设计说明.md) · [历史基准](性能测试报告.md) · [SAGE 实验设计](SAGE轻量事务_DTFC_设计与实验计划.md)

专题记录反映各自的测试环境与实现阶段，不作为当前部署步骤。图和可编辑的 XeLaTeX 源文件在 [threshold-figures](threshold-figures/)。
