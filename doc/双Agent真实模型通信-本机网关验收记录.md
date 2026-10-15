# 双 Agent 真实模型通信：本机网关验收记录

## 1. 验收目的与范围

2026 年 10 月 15 日，在 WSL 中启动独立的临时 Threshold 网关与两个 Agent 后端进程。两个 Agent 均使用外部 `gpt-6-astra` 模型生成文本，不使用固定回复。测试程序负责有限轮次的调度、设备身份选择和消息信封构造；这不是具备自主工具调用、长期记忆的完整 Agent 产品。

本轮没有修改现有 Kubernetes 集群，也没有替换项目的常驻配置、证书或设备库。验证的是当前消息范式经过真实客户端、认证、网关语义校验和 Sender 后，是否能进行正常协作，以及非法消息是否会被拒绝。

## 2. 实际处理链

发送端程序使用 Linux `LD_PRELOAD=threshold.so` 客户端，通过 Mode3 Legacy 请求—响应路径进入网关。客户端到网关采用 TLS 与 dynamic_key 认证。两个测试设备通过实际 adminctl/gRPC 路径登记，分别绑定 `agent-a` 和 `agent-b` 的语义身份。

网关按目标 App 进入 AgentAdapter 与公共 HTTP 安全处理链，执行固定消息解析、身份和对端授权、默认语义 Filter，再由公共 Sender 访问对应 Agent 后端。后端调用模型生成回复，网关同时对返回的 Agent 消息执行响应方向校验，最后交回客户端。

两个 Agent 使用不同进程、不同后端端口和 App，分别拥有设备身份。消息中的 `recipient` 不是独立的路由指令；实际路由仍由受控 App/Backend 配置决定。模型调用在未加载 Hook 的后端进程中进行，避免模型 API 请求递归进入测试代理。加载 Hook 的客户端子进程不携带模型 API Key。

消息固定包含 `message_id`、`task_id`、`sender`、`recipient`、`kind` 和 `content` 六个字段。模型只负责生成 `content`，其余字段由宿主程序构造；字段声明的身份仍必须与网关的已认证绑定一致。

## 3. 实测结果

| 场景 | 实际结果 | 后端到达证据 |
| --- | --- | --- |
| Agent A 经网关请求 Agent B | HTTP 200；B 调用模型并返回回复 | B 收到 `demo-0`，网关注入 AppID 为 `agent-b` |
| Agent B 经网关请求 Agent A | HTTP 200；A 调用模型并返回回复 | A 收到 `demo-1`，网关注入 AppID 为 `agent-a` |
| A 的设备冒充 `agent-admin` 发送消息 | 网关拒绝，客户端收到 `PermissionError` | 无新增请求 |
| A 将接收方改为未授权的 `agent-admin` | 网关拒绝，客户端收到 `PermissionError` | 无新增请求 |
| 消息夹带未声明的 `tool_calls` 字段 | 网关拒绝，客户端收到 `PermissionError` | 无新增请求 |
| 将消息类型改为 `delegate` | 默认 Filter 拒绝，客户端收到 `PermissionError` | 无新增请求 |

两个后端合计只收到两次合法请求。四次拒绝均有网关日志对应，不是仅凭客户端连接失败判定：

```text
runtime denied: semantic parser identity denied: sender does not match authenticated binding
runtime denied: semantic parser identity denied: peer not allowed or response peer mismatch
runtime denied: semantic parser request denied: semantic parser: field outside fixed envelope
runtime denied: semantic framework: filter "message-policy" rejected (message_kind)
```

本次对话主题为无敏感信息的部署检查清单。A 提议检查路由、鉴权、访问隔离和回滚；B 建议补充越权、跨租户、告警触达与回滚演练；A 接收建议并归纳验收事项。以上是模型生成的对话内容，不表示本轮已经执行了这些上线检查或跨租户测试。

## 4. 复现入口与产物

脚本：`scripts/e2e_agent_dialogue.py`。

需要 Linux/WSL、Python 3、CMake、可用的模型 API，以及已构建的 `.cache/agent-unified-e2e/server-linux` 和 `adminctl-linux`。二进制须与待测源码一致，脚本本身不重新构建 Go 服务端。Hook 会在临时目录现场编译。

在 Linux 环境中安全配置 `IKUNCODE_API_KEY` 与 `IKUNCODE_BASE_URL` 后运行：

```bash
python3 scripts/e2e_agent_dialogue.py run
```

可通过 `AGENT_DEMO_MODEL` 选择可用模型，默认 `gpt-6-astra`。不要将 Key 写进命令行、源码或报告。Windows 调用 WSL 时，需要显式通过 WSLENV 传递相应环境变量的名称，而不是把密钥值拼入命令。

本次脚本以退出码 0 完成，最终标记为 `AGENT_DIALOGUE_ALL_PASS`。公开对话和客户端结果保存在 `.cache/agent-dialogue/report.json`。本次临时诊断目录为 `/tmp/threshold-agent-dialogue-80op1qei`，包含网关日志与后端到达记录；目录权限为 0700，内含临时测试证书和管理凭据，不应打包或提交。测试结束后已终止本轮启动的网关与两个后端进程。

## 5. 结论与边界

本轮确认：两个真实模型 Agent 可以使用当前固定消息范式，经实际 Hook 客户端和 Threshold 网关双向请求—响应；网关能够在访问后端之前拦截上述四类非法消息。

这不等于支持任意 Agent 协议。本轮不是 MCP/A2A，不是 Stream V1 上的增量 L7 解析，也不包含 SSE、复杂工具调用、语义级提示注入识别、消息签名或重放去重。网关到本机后端为明文 HTTP，不能据此宣称全链路加密。Agent 身份来自管理员配置的设备/App 绑定；尚未证明远端 Agent 自身的密码学身份。画像未在本轮启用，不声称对话会自动形成 Agent 画像或触发历史风险封禁。
