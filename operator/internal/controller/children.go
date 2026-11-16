package controller

import (
	"reflect"

	"Threshold/operator/internal/observation"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/cache"
)

const bootstrapIndex = "bootstrapConfig"
const uidIndex = "clusterUID"

// WatchChildren 必须在 Run 前调用。子资源只触发复查，不能直接指挥扩缩容。
func (c *Controller) WatchChildren(observed *observation.Cache) error {
	if err := c.informer.AddIndexers(cache.Indexers{
		bootstrapIndex: func(obj any) ([]string, error) {
			cr := obj.(*unstructured.Unstructured)
			name, _, _ := unstructured.NestedString(cr.Object, "spec", "configMapName")
			if name == "" {
				return nil, nil
			}
			return []string{cr.GetNamespace() + "/" + name}, nil
		},
		uidIndex: func(obj any) ([]string, error) {
			return []string{string(obj.(*unstructured.Unstructured).GetUID())}, nil
		},
	}); err != nil {
		return err
	}
	for resource, informer := range observed.Informers() {
		handle := func(obj any) { c.enqueueChild(resource, obj) }
		if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: handle, DeleteFunc: handle,
			UpdateFunc: func(old, current any) {
				a, aok := old.(*unstructured.Unstructured)
				b, bok := current.(*unstructured.Unstructured)
				if !aok || !bok || childChanged(resource, a, b) {
					// 归属变化时，两边原来关联的 CR 都需要复查。
					handle(old)
					handle(current)
				}
			},
		}); err != nil {
			return err
		}
		c.children = append(c.children, informer)
	}
	return nil
}

func (c *Controller) enqueueChild(resource schema.GroupVersionResource, obj any) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	child, ok := obj.(*unstructured.Unstructured)
	if !ok || child.GetNamespace() != c.namespace {
		return
	}
	enqueueIndex := func(index, key string) {
		if key == "" {
			return
		}
		parents, err := c.informer.GetIndexer().ByIndex(index, key)
		if err == nil {
			for _, parent := range parents {
				c.enqueue(parent)
			}
		}
	}
	if resource == observation.ConfigMaps {
		enqueueIndex(bootstrapIndex, child.GetNamespace()+"/"+child.GetName())
	}
	if resource == observation.Claims {
		enqueueIndex(uidIndex, child.GetLabels()["threshold.io/cluster-uid"])
	}
	owner := metav1.GetControllerOf(child)
	if owner == nil {
		return
	}
	if owner.Kind == "ThresholdCluster" && owner.APIVersion == Resource.GroupVersion().String() {
		enqueueIndex(uidIndex, string(owner.UID))
	} else if resource == observation.Pods && owner.Kind == "StatefulSet" && owner.APIVersion == "apps/v1" {
		// StatefulSet 与 CR 同名。入队仅为通知，实际协调仍核对归属链。
		c.queue.Add(child.GetNamespace() + "/" + owner.Name)
	}
}

func childChanged(resource schema.GroupVersionResource, a, b *unstructured.Unstructured) bool {
	if a.GetUID() != b.GetUID() || !a.GetDeletionTimestamp().Equal(b.GetDeletionTimestamp()) ||
		!reflect.DeepEqual(a.GetOwnerReferences(), b.GetOwnerReferences()) ||
		!reflect.DeepEqual(a.GetLabels(), b.GetLabels()) {
		return true
	}
	switch resource {
	case observation.Pods:
		return observation.PodReady(a) != observation.PodReady(b)
	case observation.Claims:
		return false // 只关心卷身份和删除，不因绑定状态重复触发。
	default:
		// 忽略 resourceVersion、managedFields 和 status；自己的 apply 不应形成写入自循环。
		for _, field := range []string{"spec", "data", "binaryData", "immutable"} {
			if !reflect.DeepEqual(a.Object[field], b.Object[field]) {
				return true
			}
		}
		return false
	}
}
