package security

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"Threshold/server/security/runtimeplugin"
)

// 假插件仅记录公共执行协议，不连接真实微服务；因此可单独验证发送前后的边界。
type effectTestPlugins struct {
	decide func(context.Context, runtimeplugin.Request) (runtimeplugin.Decision, error)
	commit func(context.Context, runtimeplugin.DecisionToken) error
	abort  func(context.Context, runtimeplugin.DecisionToken) error
}

func (p *effectTestPlugins) Decide(ctx context.Context, r runtimeplugin.Request) (runtimeplugin.Decision, error) {
	return p.decide(ctx, r)
}
func (p *effectTestPlugins) Commit(ctx context.Context, tok runtimeplugin.DecisionToken) error {
	return p.commit(ctx, tok)
}
func (p *effectTestPlugins) Abort(ctx context.Context, tok runtimeplugin.DecisionToken) error {
	return p.abort(ctx, tok)
}

func TestEffectExecutorEffectBoundaries(t *testing.T) {
	errDecide, errCommit, errEffect := errors.New("decide failed"), errors.New("commit failed"), errors.New("effect failed")
	cases := []struct {
		name      string
		mode      runtimeplugin.CommitMode
		deny      bool
		decideErr error
		commitErr error
		effectErr error
		want      []string
		wantErr   bool
	}{
		{"before", runtimeplugin.CommitBeforeEffect, false, nil, nil, nil, []string{"decide", "commit", "effect"}, false},
		{"after", runtimeplugin.CommitAfterEffect, false, nil, nil, nil, []string{"decide", "effect", "commit"}, false},
		{"deny", runtimeplugin.CommitAfterEffect, true, nil, nil, nil, []string{"decide"}, true},
		{"decide_error", runtimeplugin.CommitAfterEffect, false, errDecide, nil, nil, []string{"decide"}, true},
		{"precommit_error", runtimeplugin.CommitBeforeEffect, false, nil, errCommit, nil, []string{"decide", "commit", "abort"}, true},
		{"effect_error_after", runtimeplugin.CommitAfterEffect, false, nil, nil, errEffect, []string{"decide", "effect", "abort"}, true},
		{"effect_error_before", runtimeplugin.CommitBeforeEffect, false, nil, nil, errEffect, []string{"decide", "commit", "effect"}, true},
		// 后端效果成功后提交失败，不能 Abort 冒充回滚，也不能自动重发后端。
		{"postcommit_error", runtimeplugin.CommitAfterEffect, false, nil, errCommit, nil, []string{"decide", "effect", "commit"}, true},
		{"invalid_mode", runtimeplugin.CommitMode("invalid"), false, nil, nil, nil, []string{"decide", "abort"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			p := &effectTestPlugins{
				decide: func(context.Context, runtimeplugin.Request) (runtimeplugin.Decision, error) {
					calls = append(calls, "decide")
					return runtimeplugin.Decision{Allowed: !tc.deny, CommitMode: tc.mode, Token: &runtimeplugin.DecisionToken{}}, tc.decideErr
				},
				commit: func(context.Context, runtimeplugin.DecisionToken) error {
					calls = append(calls, "commit")
					return tc.commitErr
				},
				abort: func(ctx context.Context, _ runtimeplugin.DecisionToken) error {
					calls = append(calls, "abort")
					if ctx.Err() != nil {
						t.Error("清理上下文不应已取消")
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Error("清理上下文必须有截止时间")
					}
					return errors.New("cleanup failure must not hide original failure")
				},
			}
			got, err := (&EffectExecutor{plugins: p}).Execute(context.Background(), &runtimeplugin.Request{Protocol: "http"}, func() ([]byte, error) {
				calls = append(calls, "effect")
				return []byte("response"), tc.effectErr
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("calls=%v, want=%v", calls, tc.want)
			}
			if !tc.wantErr && string(got) != "response" {
				t.Fatalf("response=%q", got)
			}
			if tc.effectErr != nil && !errors.Is(err, tc.effectErr) {
				t.Fatalf("原始发送错误丢失: %v", err)
			}
		})
	}
}

func TestEffectExecutorCancellationAndOpaque(t *testing.T) {
	for _, name := range []string{"opaque", "already_cancelled", "cancel_during_decide_after", "cancel_during_decide_before"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls []string
			mode := runtimeplugin.CommitAfterEffect
			if name == "cancel_during_decide_before" {
				mode = runtimeplugin.CommitBeforeEffect
			}
			p := &effectTestPlugins{
				decide: func(context.Context, runtimeplugin.Request) (runtimeplugin.Decision, error) {
					calls = append(calls, "decide")
					cancel()
					return runtimeplugin.Decision{Allowed: true, CommitMode: mode, Token: &runtimeplugin.DecisionToken{}}, nil
				},
				commit: func(context.Context, runtimeplugin.DecisionToken) error { calls = append(calls, "commit"); return nil },
				abort: func(cleanup context.Context, _ runtimeplugin.DecisionToken) error {
					calls = append(calls, "abort")
					if cleanup.Err() != nil {
						t.Error("取消请求后仍需有效的独立清理上下文")
					}
					return nil
				},
			}
			operation := &runtimeplugin.Request{}
			if name == "opaque" {
				operation = nil
			}
			if name == "already_cancelled" {
				cancel()
			}
			_, err := (&EffectExecutor{plugins: p}).Execute(ctx, operation, func() ([]byte, error) { calls = append(calls, "effect"); return nil, nil })
			var want []string
			switch name {
			case "opaque":
				want = []string{"effect"}
			case "cancel_during_decide_after":
				want = []string{"decide", "abort"}
			case "cancel_during_decide_before":
				want = []string{"decide", "commit"}
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("calls=%v, want=%v", calls, want)
			}
			if name != "opaque" && !errors.Is(err, context.Canceled) {
				t.Fatalf("取消错误丢失: %v", err)
			}
			if name == "opaque" && err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEffectExecutorConcurrentProtocols(t *testing.T) {
	// 所有协议与并发请求复用一个执行器；事务令牌必须保持各自 RequestID，不能串请求。
	var mu sync.Mutex
	committed := make(map[string]int)
	decided := make(map[string]string)
	p := &effectTestPlugins{
		decide: func(_ context.Context, req runtimeplugin.Request) (runtimeplugin.Decision, error) {
			mu.Lock()
			decided[req.RequestID] = req.Protocol
			mu.Unlock()
			return runtimeplugin.Decision{Allowed: true, CommitMode: runtimeplugin.CommitAfterEffect, Token: &runtimeplugin.DecisionToken{RequestID: req.RequestID}}, nil
		},
		commit: func(_ context.Context, tok runtimeplugin.DecisionToken) error {
			mu.Lock()
			committed[tok.RequestID]++
			mu.Unlock()
			return nil
		},
		abort: func(context.Context, runtimeplugin.DecisionToken) error {
			t.Error("成功请求不应 Abort")
			return nil
		},
	}
	executor := &EffectExecutor{plugins: p}
	protocols := []string{"http", "agent.chat", "agent.delegation"}
	var wg sync.WaitGroup
	for i := 0; i < 90; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("request-%d", i)
			result, err := executor.Execute(context.Background(), &runtimeplugin.Request{RequestID: id, Protocol: protocols[i%len(protocols)]}, func() ([]byte, error) { return []byte(id), nil })
			if err != nil || string(result) != id {
				t.Errorf("request=%s result=%q err=%v", id, result, err)
			}
		}(i)
	}
	wg.Wait()
	if len(committed) != 90 || len(decided) != 90 {
		t.Fatalf("committed=%d decided=%d", len(committed), len(decided))
	}
	for i := 0; i < 90; i++ {
		id := fmt.Sprintf("request-%d", i)
		if committed[id] != 1 || decided[id] != protocols[i%len(protocols)] {
			t.Errorf("请求隔离失败: %s", id)
		}
	}
}
