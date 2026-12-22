package main

import (
	"Threshold/operator/internal/runtimepolicy"
	"context"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// 归属与 Operator 共用同一解析器，不用可能落后的发现缓存来授权写入。
// present 和 absent 都是持续声明；从列表移除才表示交还管理权。
func ownershipCheck(client dynamic.Interface, namespace, name string) func(context.Context, string) error {
	api := client.Resource(schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}).Namespace(namespace)
	return func(ctx context.Context, id string) error {
		// 与发现端复用仅允许按名称 list/watch 的 Role，留空 resourceVersion 读取最新状态。
		list, err := api.List(ctx, metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.name", name).String()})
		if err != nil || len(list.Items) != 1 || list.Items[0].GetName() != name {
			return status.Error(codes.Unavailable, "cannot verify ThresholdCluster ownership")
		}
		cr := &list.Items[0]
		if cr.GetDeletionTimestamp() != nil {
			return status.Error(codes.FailedPrecondition, "ThresholdCluster is deleting")
		}
		apps, err := runtimepolicy.Desired(cr)
		if err != nil {
			return status.Error(codes.FailedPrecondition, "invalid spec.runtime.apps")
		}
		for _, app := range apps {
			if id == "" || id == app.ID {
				return status.Error(codes.FailedPrecondition, "Operator owns App configuration; update spec.runtime.apps or relinquish ownership first")
			}
		}
		return nil
	}
}
