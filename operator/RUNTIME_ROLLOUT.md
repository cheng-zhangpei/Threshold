# 动态 App 配置：如何判断一次更新成功

修改 ThresholdCluster 的 spec.runtime.apps 后，可用下面的命令检查：

    kubectl get thresholdcluster threshold -n threshold-system -o jsonpath='{.metadata.generation} {.status.runtimePolicy}'

先核对 observedGeneration 与当前 CR generation。LeaderVerified 表示 Operator 在
同一份 Leader 的 ListApps 快照中核对过所有显式托管的 App；version 是这份快照的
运行时配置版本，不是 Raft 成员配置版本。Unconfirmed 表示这轮无法确认，不能据此
断言写入失败；控制器下轮重新读取。未声明托管 App 时不产生新的验证记录。
状态只代表最近的观测，不承诺所有副本同时发布、旧请求已排空或多个 App 原子更新。
升级时要同时更新 CRD、Operator 和 Server；只更新镜像不会扩展 CRD 的 status schema。

集群模式下，完整配置替换、App upsert 和 delete 使用动作、原 expectedVersion 和
业务参数派生稳定的请求 ID。收到超时，可使用相同参数和原版本重试。若已成功，返回
持久化的历史回执，即使当前版本已更新；不要把回执版本误认为此刻的最新版本。
不同意图不能用旧版本覆盖新值。新机制不为升级前的随机请求 ID 补造回执。
单机非 Raft 模式保留原有 CAS 行为。

普通配置发布后，已经开始的操作仍用原 Adapter、连接池及响应策略；新操作使用新代。
最多保留一代等待排空，更频繁的发布会等待。外部插件没有保证服务端配置多代并存，
因此涉及外部插件时先排空，再配置。已建立的透明 TCP 流不会被迁移到新后端；
这不是主动踢除存量连接的机制。Raft 安全模式和 Operator 的重试是不同层次的保证。
