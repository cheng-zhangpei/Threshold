// Package observation 管理命名空间内的部署观察缓存，不负责写资源。
package observation

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

var (
	Deployments  = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
	StatefulSets = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}
	Pods         = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	Services     = schema.GroupVersionResource{Version: "v1", Resource: "services"}
	ConfigMaps   = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
	Claims       = schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}
)

type Cache struct {
	informers map[schema.GroupVersionResource]cache.SharedIndexInformer
}

// 仅启用独立控制面时需要额外 Deployment 权限；旧安装无需扩大 RBAC。
func NewControlPlane(client dynamic.Interface, ns string) *Cache {
	c := &Cache{informers: make(map[schema.GroupVersionResource]cache.SharedIndexInformer)}
	for _, r := range []schema.GroupVersionResource{Services, Deployments} {
		c.informers[r] = dynamicinformer.NewFilteredDynamicInformer(client, r, ns, 0, nil, nil).Informer()
	}
	return c
}

func New(client dynamic.Interface, namespace string) *Cache {
	c := &Cache{informers: make(map[schema.GroupVersionResource]cache.SharedIndexInformer)}
	for _, resource := range []schema.GroupVersionResource{StatefulSets, Pods, Services, ConfigMaps, Claims} {
		c.informers[resource] = dynamicinformer.NewFilteredDynamicInformer(client, resource, namespace, 0, nil, nil).Informer()
	}
	return c
}

func (c *Cache) Informers() map[schema.GroupVersionResource]cache.SharedIndexInformer {
	return c.informers
}

// Get 返回独立快照。缓存缺项不回退到 API Server，避免把每轮观察重新变成轮询。
func (c *Cache) Get(resource schema.GroupVersionResource, ns, name string) (*unstructured.Unstructured, error) {
	informer, ok := c.informers[resource]
	if !ok || !informer.HasSynced() {
		return nil, fmt.Errorf("observation cache for %s is not synced", resource.Resource)
	}
	obj, found, err := informer.GetIndexer().GetByKey(ns + "/" + name)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, apierrors.NewNotFound(resource.GroupResource(), name)
	}
	return obj.(*unstructured.Unstructured).DeepCopy(), nil
}

// Read 保留独立调用者（例如单测）的直读入口；生产由 main 注入缓存。
func Read(ctx context.Context, c *Cache, client dynamic.Interface, resource schema.GroupVersionResource, ns, name string) (*unstructured.Unstructured, error) {
	if c != nil {
		return c.Get(resource, ns, name)
	}
	return client.Resource(resource).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
}

func PodReady(pod *unstructured.Unstructured) bool {
	if pod.GetDeletionTimestamp() != nil {
		return false
	}
	conditions, _, _ := unstructured.NestedSlice(pod.Object, "status", "conditions")
	for _, condition := range conditions {
		if value, ok := condition.(map[string]any); ok && value["type"] == "Ready" && value["status"] == "True" {
			return true
		}
	}
	return false
}
