// Package discovery 是独立控制面使用的只读 Kubernetes 适配器。
// 放在已有 client-go 模块，避免把 Kubernetes 依赖引入网关和客户端。
package discovery

import (
	core "Threshold/controlplane/discovery"
	"context"
	"fmt"
	"strconv"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

var resource = schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}

// Run 每个 Hub 只订阅一个 CR。首次 LIST 和后续 WATCH 走同一个处理函数。
// 与 Operator 的控制循环不同，这里恰恰需要 generation 不变的 status 更新。
func Run(ctx context.Context, client dynamic.Interface, ns, name string, hub *core.Hub, report func(error)) error {
	if ns == "" || name == "" || hub == nil || client == nil || report == nil {
		return fmt.Errorf("missing discovery parameters")
	}
	inf := dynamicinformer.NewFilteredDynamicInformer(client, resource, ns, 0, cache.Indexers{}, func(opts *metav1.ListOptions) {
		opts.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
	}).Informer()
	var published bool
	var uid types.UID
	consume := func(obj any) {
		cr, ok := obj.(*unstructured.Unstructured)
		if !ok || cr.GetNamespace() != ns || cr.GetName() != name {
			return
		}
		if published && uid != cr.GetUID() {
			_ = hub.Replace(nil)
			published = false
		}
		uid = cr.GetUID()
		list, found, err := unstructured.NestedSlice(cr.Object, "status", "membership", "endpoints")
		if err != nil {
			report(err)
			return
		}
		if cr.GetDeletionTimestamp() != nil || !found {
			// 初始未发布不造空快照；原先有值的 CR 被删除或清空时撤回旧入口。
			if published {
				_ = hub.Replace(nil)
				published = false
			}
			return
		}
		nodes := make([]core.Endpoint, 0, len(list))
		for _, item := range list {
			row, _ := item.(map[string]any)
			key, _ := row["memberID"].(string)
			address, _ := row["address"].(string)
			id, e := strconv.ParseUint(key, 10, 64)
			if e != nil {
				report(fmt.Errorf("invalid discovery memberID"))
				return
			}
			nodes = append(nodes, core.Endpoint{ID: id, Address: address})
		}
		rev, versioned, err := unstructured.NestedInt64(cr.Object, "status", "membership", "topologyVersion")
		if err != nil || (versioned && rev <= 0) {
			report(fmt.Errorf("invalid topologyVersion"))
			return
		}
		if err = hub.ReplaceTopology(nodes, uint64(rev)); err != nil {
			report(err)
			return
		}
		published = true
	}
	_, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    consume,
		UpdateFunc: func(_, cur any) { consume(cur) },
		DeleteFunc: func(obj any) {
			key, e := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
			if e == nil && key == ns+"/"+name && published {
				_ = hub.Replace(nil)
				published = false
			}
		},
	})
	if err != nil {
		return err
	}
	inf.RunWithContext(ctx)
	return ctx.Err()
}
