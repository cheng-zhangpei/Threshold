# 独立管理口验收记录

环境：单节点 minikube，threshold-system，既有三个 Raft 网关，另起临时控制面使用原 discovery 只读身份。测试客户端直接使用与 adminctl 相同的 gRPC 协议，管理入口使用 mTLS，Token 由网关验证。本轮不是 CLI 命令、完整 Agent 语义链路或跨宿主机容灾测试。

| 场景 | 实际检查 |
|---|---|
| 指纹 | 独立测试设备注册、撤销后，三节点分别查到存在、消失 |
| App | 初始版本 7，新增到 8，过期版本删除被拒绝，正确版本删除到 9，逐节点核对版本及摘要 |
| CR 所有权 | spec.runtime.apps 中临时声明测试 ID 为 absent，Operator 报 LeaderVerified，外部 UpsertApp、DeleteApp、整份 ReloadSecurityRuntime 均返回 FailedPrecondition；随后撤回声明 |
| 策略发布 | 核实版本 9 与规范化备份摘要一致，增加临时 App 和限定来源、目标、路径、方法的授权规则，版本 10 三节点发布后签发成功 |
| 恢复 | 版本 11 三节点与版本 9 摘要一致，原签发请求再次提交被拒绝；不代表已签令牌立即失效 |
| 设备认证 | 隔离单成员 Raft 组设置 dynamic_key 并读回，非法模式被拒绝；未给原集群留下额外认证模式记录 |

首次校验发现版本 7 和 9 摘要不同，停止全量写入。用相同配置重建规范化 YAML，移除新增的默认关闭且为空的 semantic_parsers 段后复现版本 7 摘要。恢复目标是当前格式版本 9，不是回退版本号。冲突验证期间临时控制面出现 API 网络写入被拒和握手 EOF，重建临时控制面后验证通过；未更改安全策略。

临时实例、测试密钥和实验镜像已清理，未替换原 Discovery Deployment。原集群三个网关仍为 Ready、零重启。管理口启用方式见 README。
