# SAGE 轻量事务：Durable Taint-First Commit（DTFC）

## 1. 问题

旧路径为：

```text
Decide -> backend effect -> Commit SAGE state
```

若后端效果已经发生，而随后 SAGE `Commit` 失败，真实世界已经出现信息流，监控状态却没有记录该流。普通 HTTP 后端不支持 prepare/rollback，因此直接套用传统 2PC 既重，也无法让任意工具自然成为事务参与者。

## 2. SAGE 可利用的特殊性质

SAGE 的基础 union-flow 状态是保守、单调的：执行动作只会向写位置增加事件污点，不会删除标签。由此可以将顺序改为：

```text
Resolve -> Decide -> durable Commit taint post-state -> backend effect
```

该协议称为 Durable Taint-First Commit（DTFC）。

- 若 durable commit 失败，后端尚未执行，调用 fail closed；
- 若 durable commit 成功且后端成功，抽象状态与真实效果一致；
- 若 durable commit 成功但后端失败，抽象状态是实际状态的保守上近似，可能增加良性阻断，但不会漏记已经发生的信息流；
- 若 Commit 响应丢失，重复 `Commit(decision_id)` 返回相同版本，不重复推进状态；
- sidecar 重启后从精确 domain generation 的 durable snapshot 恢复；generation 不匹配时拒绝加载。

因此 DTFC 提供的是**信息流安全原子性**：受保护效果可见之前，其对应的保守污点后态已经 durable。它不声称普通业务效果 exactly-once，也不对任意 HTTP API 提供回滚。

## 3. 与 2PC 的差异

| 性质 | 传统 2PC | DTFC |
| --- | --- | --- |
| 参与者 | SAGE、后端、协调器 | 仅 SAGE durable store |
| 后端要求 | 支持 prepare/commit/abort | 普通被中介工具即可 |
| 协调日志 | 必需 | 不需要全局协调日志 |
| 阻塞恢复 | 可能存在 in-doubt 参与者 | SAGE snapshot 本地恢复 |
| 后端失败 | 全局 abort | 保留保守污点状态 |
| 代价 | 高，适用面窄 | 一次 durable state write |
| 保证 | 业务原子提交 | 信息流状态不落后于真实效果 |

## 4. 适用条件

DTFC 的安全论证依赖：

1. SAGE 使用追加式/单调污点语义；
2. 后端效果必须经过 Threshold，且只在 durable commit 成功后发生；
3. manifest 对动作读写和生成标签是保守的；
4. durable store 的原子替换和 fsync 成功是效果放行的前提；
5. 域 generation 与 durable snapshot 必须精确匹配。

若未来加入可信 sanitizer 或标签删除，DTFC 的“后端失败只产生安全上近似”不再自动成立，必须为删除操作提供更强事务或补偿协议。

## 5. 当前实现

- Threshold `sage_domains[].commit_mode`：
  - 默认 `taint_first`；
  - `effect_first_legacy` 仅保留用于对照实验。
- SAGE runtime 可通过 `--state-dir` 开启 per-domain append-only durable journal；
- 每次 Commit 追加完整保守后态并 fsync；启动恢复后用原子替换生成压缩 checkpoint；
- `decision_id` 的最近 1,024 个提交结果被保存，用于幂等重试；
- journal 记录 domain id、domain version、state version 和完整非空污点状态；
- 恢复时 generation 不匹配直接 fail closed。

## 6. 必须实验

功能矩阵：

1. 正常 DTFC：Commit 先于后端效果；
2. durable pre-commit 失败：后端效果数为 0；
3. 后端失败：SAGE state version 已推进，恢复后仍保留；
4. Commit 响应丢失/重复：相同 decision id 返回相同版本；
5. sidecar 重启：敏感状态恢复，后续外发仍被拒绝；
6. generation 漂移：旧 snapshot 不被新 manifest 静默继承；
7. legacy 对照：复现“后端已执行、Commit 失败”的旧缺口。

性能矩阵：

- 内存提交（旧原型）；
- DTFC 原子 snapshot；
- 并发 1/4，域数 1/4；
- 报告端到端 p50/p95/p99、goodput、冲突率和 snapshot 大小；
- 单独报告后端失败造成的保守污染率，不将其计为安全失败。

## 7. 论文表述边界

可以写：

> SAGE exploits monotone union-flow state to durably commit a conservative taint post-state before releasing a mediated effect. Crashes can introduce conservative ghost taint, but cannot leave an executed effect absent from the recovered monitor state.

不能写：

- “SAGE 为任意工具实现了分布式事务”；
- “后端效果 exactly-once”；
- “支持标签删除或 sanitizer 的同等保证”；
- “DTFC 不产生可用性或 BBR 代价”。
