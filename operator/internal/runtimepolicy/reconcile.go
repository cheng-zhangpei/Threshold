// Package runtimepolicy 把 CR 中的 App 期望状态送到网关控制面。
// Kubernetes 资源协调与 Raft 策略提交是两件事：前者创建 Pod，后者改变正在运行的安全姿态。
package runtimepolicy

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	pb "Threshold/pkg/proto/pb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

type App struct {
	ID       string   `json:"id"`
	State    string   `json:"state,omitempty"`
	Domains  []string `json:"domains,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Backends []string `json:"backends,omitempty"`
	Subnet   string   `json:"subnet,omitempty"`
	LBPolicy string   `json:"lbPolicy,omitempty"`
}

// Session 只封装一个 Leader 会话。接口便于测试 CAS/重试，不模拟 Raft 的底层算法。
type Session interface {
	List(context.Context) (*pb.ListAppsResponse, error)
	Upsert(context.Context, uint64, *pb.AppResource) (*pb.AppMutationResponse, error)
	Delete(context.Context, uint64, string) (*pb.AppMutationResponse, error)
	Close() error
}
type Connector interface {
	Connect(context.Context, *unstructured.Unstructured) (Session, error)
}
type Reconciler struct {
	Client    dynamic.Interface
	Connector Connector
}

var resource = schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}

// Desired 的列表不是“全量替换所有 App”。只管理明确列出的 ID；移除列表项意味着
// 放弃持续管理，不删除网关中的 App。删除必须显式声明 state: absent，避免误删手工配置。
func Desired(cr *unstructured.Unstructured) ([]App, error) {
	raw, found, err := unstructured.NestedSlice(cr.Object, "spec", "runtime", "apps")
	if err != nil {
		return nil, fmt.Errorf("runtime.apps 类型错误")
	}
	if !found {
		return nil, nil
	}
	if len(raw) > 64 {
		return nil, fmt.Errorf("runtime.apps 最多 64 项")
	}
	var apps []App
	seen := map[string]bool{}
	for _, value := range raw {
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("App 必须是对象")
		}
		get := func(k string) (string, error) {
			v, exists := obj[k]
			if !exists {
				return "", nil
			}
			s, ok := v.(string)
			if !ok {
				return "", fmt.Errorf("App 字段 %s 必须是字符串", k)
			}
			return s, nil
		}
		var a App
		fields := map[string]*string{"id": &a.ID, "state": &a.State, "subnet": &a.Subnet, "lbPolicy": &a.LBPolicy}
		for k, p := range fields {
			s, e := get(k)
			if e != nil {
				return nil, e
			}
			*p = s
		}
		if a.ID == "" || len(a.ID) > 128 || strings.ContainsAny(a.ID, " \t\r\n") || seen[a.ID] {
			return nil, fmt.Errorf("App ID 非法或重复")
		}
		seen[a.ID] = true
		if a.State == "" {
			a.State = "present"
		}
		if a.State != "present" && a.State != "absent" {
			return nil, fmt.Errorf("App state 必须是 present 或 absent")
		}
		for k, p := range map[string]*[]string{"domains": &a.Domains, "paths": &a.Paths, "backends": &a.Backends} {
			values, exists, e := unstructured.NestedStringSlice(obj, k)
			if e != nil {
				return nil, fmt.Errorf("App %s 必须是字符串列表", k)
			}
			if exists {
				*p = values
			}
			if len(values) > 64 {
				return nil, fmt.Errorf("App 字段超出数量预算")
			}
			for _, v := range values {
				if v == "" || len(v) > 2048 || strings.ContainsAny(v, "\r\n") {
					return nil, fmt.Errorf("App 字段包含空值或非法字符")
				}
			}
		}
		if a.State == "absent" {
			if len(a.Domains)+len(a.Paths)+len(a.Backends) > 0 || a.Subnet != "" || a.LBPolicy != "" {
				return nil, fmt.Errorf("absent App 只能指定 ID/state")
			}
		} else {
			if len(a.Backends) == 0 {
				return nil, fmt.Errorf("present App 至少一个 backend")
			}
			for _, b := range a.Backends {
				host, port, e := net.SplitHostPort(b)
				if e != nil || host == "" || port == "" {
					return nil, fmt.Errorf("backend 必须是 host:port")
				}
			}
			if a.Subnet != "" {
				if _, _, e := net.ParseCIDR(a.Subnet); e != nil {
					return nil, fmt.Errorf("App subnet 非法")
				}
			}
		}
		apps = append(apps, a)
	}
	return apps, nil
}

func protoApp(a App) *pb.AppResource {
	return &pb.AppResource{Id: a.ID, Domains: a.Domains, Paths: a.Paths, Backends: a.Backends, Subnet: a.Subnet, LbPolicy: a.LBPolicy}
}
func equal(a, b *pb.AppResource) bool {
	// 本版只声明路由字段；连接池字段不接管。比较时忽略 Pool，写入时保留当前 Pool。
	// protobuf 内部包含锁状态，不复制结构体；空列表与 nil 都表示没有声明值。
	return a.Id == b.Id && slices.Equal(a.Domains, b.Domains) && slices.Equal(a.Paths, b.Paths) && slices.Equal(a.Backends, b.Backends) && a.Subnet == b.Subnet && a.LbPolicy == b.LbPolicy
}

func (r *Reconciler) guard(ctx context.Context, cr *unstructured.Unstructured) error {
	current, e := r.Client.Resource(resource).Namespace(cr.GetNamespace()).Get(ctx, cr.GetName(), metav1.GetOptions{})
	if e != nil {
		return e
	}
	if current.GetUID() != cr.GetUID() || current.GetGeneration() != cr.GetGeneration() || current.GetDeletionTimestamp() != nil {
		return fmt.Errorf("运行中策略提交前父 CR 已变化，等待重新 reconcile")
	}
	return nil
}

// Reconcile 每轮从 Leader 读当前版本，不缓存“上轮已成功”的判断。响应丢失后重试
// 会发现实际 App 已相等而跳过写入，不会为同样配置持续追加 Raft 日志。
// 多 App 非事务：已成功的项保留，下轮继续收敛；CAS 失败不强制覆盖并发写入。
func (r *Reconciler) Reconcile(ctx context.Context, cr *unstructured.Unstructured) (retErr error) {
	// 拿到cr中我们想要管理的app
	apps, e := Desired(cr)
	if e != nil || len(apps) == 0 {
		return e
	}
	if e = r.guard(ctx, cr); e != nil {
		return e
	}
	var verified uint64
	defer func() {
		state := "LeaderVerified"
		if retErr != nil {
			state = "Unconfirmed"
			verified = 0
		}
		if err := r.report(ctx, cr, state, verified); err != nil && retErr == nil {
			retErr = err
		}
	}()
	// 链接到leader，这样我们就可以用操作Threshold的控制面板了
	session, e := r.Connector.Connect(ctx, cr)
	if e != nil {
		return e
	}
	defer session.Close()
	// 找到每一个APP对比期望
	for _, a := range apps {
		current, e := session.List(ctx)
		if e != nil {
			return fmt.Errorf("读取运行中 App 失败")
		}
		if current.Reason != "" || current.Version == 0 {
			return fmt.Errorf("运行中 App 读取未成功")
		}
		var found *pb.AppResource
		for _, item := range current.Apps {
			if item.Id == a.ID {
				found = item
				break
			}
		}
		if a.State == "absent" && found == nil {
			continue
		}
		desired := protoApp(a)
		if found != nil && a.State == "present" {
			if equal(found, desired) {
				continue
			}
			desired.Pool = found.Pool
		}
		// 查询后再检查声明，缩小旧 informer 快照造成过时策略写入的窗口。
		// Kubernetes 与 Raft 之间没有跨系统事务；检查之后仍可能竞争，后续队列会收敛。
		if e = r.guard(ctx, cr); e != nil {
			return e
		}
		var result *pb.AppMutationResponse
		if a.State == "absent" {
			result, e = session.Delete(ctx, current.Version, a.ID)
		} else {
			result, e = session.Upsert(ctx, current.Version, desired)
		}
		if e != nil {
			return fmt.Errorf("App 控制面请求失败；下轮重新发现 Leader/版本")
		}
		if !result.Success {
			return fmt.Errorf("App 控制面未提交；下轮重新读取状态")
		}
	}
	// 多 App 不是一个事务：必须从同一份 Leader 快照核验全部声明，
	// 不能把最后一次 Upsert 的成功当作整份声明已验证。
	observed, err := session.List(ctx)
	if err != nil || observed == nil || observed.Reason != "" || observed.Version == 0 {
		return fmt.Errorf("cannot verify published App policy")
	}
	index := make(map[string]*pb.AppResource, len(observed.Apps))
	for _, a := range observed.Apps {
		index[a.GetId()] = a
	}
	for _, a := range apps {
		got := index[a.ID]
		if (a.State == "absent" && got != nil) || (a.State != "absent" && (got == nil || !equal(got, protoApp(a)))) {
			return fmt.Errorf("App policy changed before verification")
		}
	}
	verified = observed.Version
	return nil
}
