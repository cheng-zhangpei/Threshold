package security

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"Threshold/server/security/runtimeplugin"
	"Threshold/server/security/semantic"
)

// operationPlugins 是公共操作执行器需要的最小插件接口。
// 协议适配器不直接管理 Decide/Commit/Abort：否则每新增一个协议或接入模式，
// 都要复制一套失败处理，容易出现某条路径漏检查、重复发送或漏清理。
type operationPlugins interface {
	Decide(context.Context, runtimeplugin.Request) (runtimeplugin.Decision, error)
	Commit(context.Context, runtimeplugin.DecisionToken) error
	Abort(context.Context, runtimeplugin.DecisionToken) error
}

// EffectExecutor 统一已解析业务操作的插件决策与实际效果之间的顺序。
// 它不负责猜协议、拼接 TCP Chunk 或选择后端；这些事实必须由上游适配层确定。
// 一个 Runtime generation 的各 Adapter 共用同一实例，实例自身不保存请求状态。
type EffectExecutor struct {
	plugins   operationPlugins
	semantics *semantic.Manager
}

// EffectResult 同时返回业务响应与规范化事件。事件是解析事实，不是安全许可，
// 也不会因为有了角色字段就自动进入可信 Agent 画像。
type EffectResult struct {
	Payload []byte
	Events  []semantic.Event
}

// Execute 接受一条已经还原边界的操作，以及唯一的效果回调。
// operation 为 nil 明确表示不透明转发：没有足够语义调用操作级插件，不能把任意
// TCP 字节伪装成 HTTP/Agent 操作。该分支仍需先完成 Adapter 的受控目标解析。
// 将来流式协议还原出完整操作后，也应调用这里，而不是复制 HTTP 的事务流程。
//
// effect 只调用一次，执行器不重试网络请求。Commit 是插件状态提交，不是后端发送；
// 后端由 effect 触发，发送失败也不能推断后端一定未产生效果。
func (e *EffectExecutor) Execute(ctx context.Context, operation *runtimeplugin.Request, effect func() ([]byte, error)) ([]byte, error) {
	result, err := e.ExecuteParsed(ctx, operation, nil, effect)
	return result.Payload, err
}

// ExecuteParsed 让不同协议把“提取完整响应消息体”作为适配职责交进来。
// 请求解析成功后才调用插件与 Sender；响应解析发生在已有事务收尾后、向客户端释放前。
// 解析失败只阻止后续释放，不能撤销已经发生的后端效果。decoder 绝不处理任意 Chunk。
func (e *EffectExecutor) ExecuteParsed(ctx context.Context, operation *runtimeplugin.Request, decoder func([]byte) ([]byte, error), effect func() ([]byte, error)) (EffectResult, error) {
	if effect == nil {
		return EffectResult{}, fmt.Errorf("operation effect is nil")
	}
	payload, events, err := e.execute(ctx, operation, decoder, nil, func(_ []byte) ([]byte, error) { return effect() }, false)
	return EffectResult{Payload: payload, Events: events}, err
}

// ExecuteMessages 将清洗后的请求体交回协议 Adapter 编码；响应亦在释放前重新编码。
// 算法不接触 Sender，协议层不能偷偷继续发送清洗前的闭包变量。
func (e *EffectExecutor) ExecuteMessages(ctx context.Context, operation *runtimeplugin.Request, decoder func([]byte) ([]byte, error), encoder func([]byte, []byte) ([]byte, error), effect func([]byte) ([]byte, error)) (EffectResult, error) {
	payload, events, err := e.execute(ctx, operation, decoder, encoder, effect, true)
	return EffectResult{Payload: payload, Events: events}, err
}

func (e *EffectExecutor) execute(ctx context.Context, operation *runtimeplugin.Request, decoder func([]byte) ([]byte, error), encoder func([]byte, []byte) ([]byte, error), effect func([]byte) ([]byte, error), canRewrite bool) ([]byte, []semantic.Event, error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("operation context is nil")
	}
	if effect == nil {
		return nil, nil, fmt.Errorf("operation effect is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var events []semantic.Event
	var responseInput semantic.Input
	var expectedPeer string
	if operation != nil && e != nil && e.semantics != nil {
		input := semantic.Input{AppID: operation.AppID, Path: operation.Path, Direction: semantic.Request,
			Body: operation.Body, ConnID: operation.ConnID, DeviceUUID: operation.DeviceUUID}
		var err error
		body, parsed, processErr := e.semantics.Process(ctx, input, "")
		events, err = parsed, processErr
		if err != nil {
			return nil, nil, err
		}
		if len(events) > 0 && events[0].Identity != nil {
			expectedPeer = events[0].Identity.PeerID
		}
		responseInput = input
		responseInput.Body = nil
		responseInput.Direction = semantic.Response
		responseInput.Anchor = semantic.NewExchangeAnchor(events)
		if e.semantics.Matches(responseInput) && decoder == nil {
			return nil, nil, fmt.Errorf("semantic parser response requires a complete-message decoder")
		}
		// 不修改调用方的操作对象；每轮只把本轮解析事件附加到本轮插件请求。
		copy := *operation
		if !canRewrite && !bytes.Equal(body, operation.Body) {
			return nil, nil, fmt.Errorf("semantic transformed request requires message encoder")
		}
		copy.Body = body
		copy.SemanticEvents = events
		operation = &copy
	}
	var decision runtimeplugin.Decision
	if operation != nil && e != nil && e.plugins != nil {
		var err error
		decision, err = e.plugins.Decide(ctx, *operation)
		if err != nil {
			return nil, nil, fmt.Errorf("runtime plugin deny: %w", err)
		}
		if !decision.Allowed {
			return nil, nil, fmt.Errorf("runtime plugin %s deny: %s", decision.PluginName, decision.Reason)
		}
		if decision.Token != nil && decision.CommitMode != runtimeplugin.CommitBeforeEffect && decision.CommitMode != runtimeplugin.CommitAfterEffect {
			e.abort(decision.Token)
			return nil, nil, fmt.Errorf("runtime plugin returned invalid commit mode %q", decision.CommitMode)
		}
		if decision.Token != nil && decision.CommitMode == runtimeplugin.CommitBeforeEffect {
			if err := e.plugins.Commit(ctx, *decision.Token); err != nil {
				e.abort(decision.Token)
				return nil, nil, fmt.Errorf("runtime plugin durable pre-commit failed before backend effect: %w", err)
			}
		}
	}
	// 检测期间调用方可能已经取消；此时不能再开始新的后端效果。
	// before_effect 已提交的保守状态不撤销，避免误把已记录的风险清掉。
	if err := ctx.Err(); err != nil {
		if decision.Token != nil && decision.CommitMode == runtimeplugin.CommitAfterEffect {
			e.abort(decision.Token)
		}
		return nil, nil, err
	}
	var body []byte
	if operation != nil {
		body = operation.Body
	}
	response, err := effect(body)
	if err != nil {
		// 保留原有 after_effect 协议的收尾语义。Abort 只释放插件待决状态，
		// 不能回滚网络效果，也不在这里自动重发。
		if decision.Token != nil && decision.CommitMode == runtimeplugin.CommitAfterEffect {
			e.abort(decision.Token)
		}
		return nil, nil, err
	}
	if decision.Token != nil && decision.CommitMode == runtimeplugin.CommitAfterEffect {
		if err := e.plugins.Commit(ctx, *decision.Token); err != nil {
			return nil, nil, fmt.Errorf("backend effect completed but runtime plugin Commit failed: %w", err)
		}
	}
	if operation != nil && e != nil && e.semantics != nil && e.semantics.Matches(responseInput) {
		body, err := decoder(response)
		if err != nil {
			return nil, nil, fmt.Errorf("semantic parser response decode denied: %w", err)
		}
		responseInput.Body = body
		updated, parsed, err := e.semantics.Process(ctx, responseInput, expectedPeer)
		if err != nil {
			return nil, nil, fmt.Errorf("semantic parser response denied: %w", err)
		}
		if !bytes.Equal(body, updated) {
			if encoder == nil {
				return nil, nil, fmt.Errorf("semantic transformed response requires message encoder")
			}
			response, err = encoder(response, updated)
			if err != nil {
				return nil, nil, fmt.Errorf("semantic response encoding failed: %w", err)
			}
		}
		events = append(events, parsed...)
	}
	return response, events, nil
}

// abort 使用独立且有界的清理上下文，避免原请求取消后清理 RPC 立即失效。
// 清理失败不覆盖原始错误；事务过期和持久化恢复仍由插件后端负责。
func (e *EffectExecutor) abort(token *runtimeplugin.DecisionToken) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = e.plugins.Abort(ctx, *token)
}
