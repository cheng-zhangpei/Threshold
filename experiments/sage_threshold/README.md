# SAGE–Threshold 统一实验框架

本目录用于运行、冻结和汇总 SAGE 与 Threshold 集成实验。所有新增实验必须保留：

1. 实验配置；
2. 原始 JSON 结果；
3. 汇总 CSV/JSON；
4. 运行环境元数据；
5. 对应的中文解释或报告。

不允许只保留论文中的最终数字。

## 研究问题

| 编号 | 问题 | 当前实验 |
| --- | --- | --- |
| RQ-I | SAGE 能否作为 Threshold 二级隔离域，在副作用前阻断已建模的机密信息泄漏？ | `integration` |
| RQ-P | 引入 SR、域绑定和真实 SAGE gRPC 的在线开销是多少？ | `performance` |
| RQ-S | 二级域数量增加、单域热点与域分片如何影响延迟和吞吐？ | `scaling` |
| RQ-F | sidecar、模型绑定或拓扑失败时，系统是否失败关闭？ | `faults` |
| RQ-T | DTFC 能否避免后端效果领先于可恢复污点状态，代价是多少？ | `dtfc` |

## 可信结论与边界

本框架可支持以下结论：在已确认的 SAGE manifest、正确的 HTTP 到动作绑定、
Threshold 可见拓扑未漂移、SAGE Runtime 可用的前提下，受保护调用在后端副作用
发生前必须获得 SAGE 许可。对已经建模为携带机密污点且写向禁止目标的动作，
系统会拒绝请求，实验同时检查后端请求计数没有增加。

本框架**不能**自动证明：

- 工具内部未声明的读取、写入、隐式流或副作用；
- 任意后端副作用和 SAGE Commit 间的通用分布式原子性；
- 多节点、跨机房、Kubernetes 或生产级容量；
- 模型本身完整或用户声明永远与工具实现一致。

## 目录与结果格式

```text
sage_threshold/
├─ README.md                 本文档
├─ manifests/                受版本控制的实验 manifest
├─ configs/                  实验矩阵配置
├─ raw/                      每一轮原始 JSON，不覆盖历史结果
├─ summary/                  CSV/JSON 汇总结果
├─ reports/                  中文报告
└─ artifacts/                后续生成的 LaTeX 表格与图片
```

每份结果均至少包含：运行时间、机器/运行时信息、随机种子、配置名、并发、请求数、
域数、成功/策略拒绝/状态冲突/错误计数、每请求时延样本或分位数、发起吞吐（offered
throughput）、成功吞吐（goodput）以及 manifest/version 信息。

## 配置口径

性能比较使用四种配置：

| 名称 | 处理路径 | 用途 |
| --- | --- | --- |
| `backend` | 客户端直连临时后端 | 本机网络与后端下界 |
| `sr` | Threshold SR 路由、授权、字段处理 | 一级隔离域开销 |
| `resolver` | SR + READY 二级域匹配 + 本地允许执行器 | 请求绑定开销 |
| `sage_grpc` | SR + Resolver + Python SAGE `Decide/Commit` | 完整在线路径 |

`resolver` 使用测试型本地允许执行器，只用于将“HTTP 绑定”与“gRPC/SAGE 状态机”
的成本拆开；安全结论只以 `sage_grpc` 及其真实 Runtime 测试为依据。

## 并发与单域串行化

当前 SAGE Runtime 对每个域维护一个 pending transition。因此，同一 SAGE 域在
Allow 后、Commit/Abort 前不接受第二个 Allow。这个机制保证状态转换线性化，但会
限制单热点域的并发。

实验必须分别报告：

- `hotspot`：所有请求落入一个二级域，观察安全状态机的串行边界；
- `sharded`：请求均匀分布到多个二级域，观察隔离域分片后可获得的并行性。

不得把多域结果描述成单域状态空间爆炸的通用解决方案；分域降低的是单次验证和
在线状态管理的局部规模。

## DTFC 事务口径

默认数据面采用 `Decide -> durable taint Commit -> backend effect`。该顺序利用
union-flow 的单调性，把后端失败变为保守的 ghost taint，而不是让真实效果领先于
监控状态。`effect_first_legacy` 仅用于复现旧协议的 post-effect Commit 缺口。

DTFC 提供信息流安全原子性，不提供任意业务后端的 exactly-once 或回滚。完整设计、
适用条件和故障矩阵见 `doc/SAGE轻量事务_DTFC_设计与实验计划.md`。

`PENDING_DECISION` 归类为 `state_conflicts`，不是通信或系统错误：它表示同一域
已有一个已允许但尚未 Commit/Abort 的状态转换。该指标必须与策略拒绝和运行错误
分开报告。

## 推荐命令

先启动真实 SAGE Runtime，或直接使用后续脚本自动启动：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_sage_benchmarks.ps1
```

关键结果会写入 `raw/`，汇总写入 `summary/`。运行前应关闭高负载后台程序、接通
电源，并记录可用内存。
