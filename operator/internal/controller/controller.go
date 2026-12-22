// Package controller 提供默认只读、显式启用资源写入的 Operator 控制循环。
// 事件只是复查当前状态的提醒，不是需要逐条重放的部署命令。
package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"Threshold/operator/internal/resources"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

// Resource must match the checked-in CRD. Dynamic clients let this first step
// watch CRs without generating typed clients or importing the gateway module.
var Resource = schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}

type Controller struct {
	namespace string
	logger    *log.Logger
	informer  cache.SharedIndexInformer
	lister    cache.GenericLister
	queue     workqueue.TypedRateLimitingInterface[string]
	writer    ResourceWriter
	runtime   RuntimeReconciler
	lifecycle RuntimeReconciler
	plane     *resources.Writer
	children  []cache.SharedIndexInformer
}

// 独立运行这个实例时不启用业务资源 Writer 或成员协调器。
func (c *Controller) ManageControlPlane(w *resources.Writer) { c.plane = w }

// NewWithCoordinator 把资源与成员的顺序交给协调者；Writer 不直接调用控制面。
// policy 只在本轮成员流程收敛后执行，避免在迁移中混入独立配置变更。
func NewWithCoordinator(client dynamic.Interface, namespace string, logger *log.Logger, coordinator, policy RuntimeReconciler) (*Controller, error) {
	c, e := NewWithRuntime(client, namespace, logger, nil, policy)
	if e != nil {
		return nil, e
	}
	c.lifecycle = coordinator
	return c, nil
}

// RuntimeReconciler 是网关 gRPC 写入边界，不是 Kubernetes 子资源 Writer。
// 分离这两个接口，才能只调试策略而不启动第二个工作负载资源管理者。
type RuntimeReconciler interface {
	Reconcile(context.Context, *unstructured.Unstructured) error
}

func NewWithRuntime(client dynamic.Interface, namespace string, logger *log.Logger, writer ResourceWriter, policy RuntimeReconciler) (*Controller, error) {
	c, e := NewWithWriter(client, namespace, logger, writer)
	if e != nil {
		return nil, e
	}
	c.runtime = policy
	return c, nil
}

// ResourceWriter is the side-effect boundary. A nil writer keeps the original
// observe-only mode; tests can supply a fake API writer without a real cluster.
type ResourceWriter interface {
	Prepare(context.Context, *unstructured.Unstructured) ([]resources.Object, error)
	Ensure(context.Context, *unstructured.Unstructured, []resources.Object) error
}

// New 只观察指定命名空间，使用一个 worker，不启用资源写入或 leader election。
func New(client dynamic.Interface, namespace string, logger *log.Logger) (*Controller, error) {
	return NewWithWriter(client, namespace, logger, nil)
}

// NewWithWriter opts into child coordination. Until leader election is added,
// run exactly one writable instance for a namespace.
func NewWithWriter(client dynamic.Interface, namespace string, logger *log.Logger, writer ResourceWriter) (*Controller, error) {
	if client == nil || logger == nil {
		return nil, fmt.Errorf("client and logger required")
	}
	if len(validation.IsDNS1123Label(namespace)) != 0 {
		return nil, fmt.Errorf("explicit valid namespace required")
	}
	observed :=
		dynamicinformer.NewFilteredDynamicInformer(client, Resource, namespace, 0, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc}, nil)
	informer := observed.Informer()
	// 把Informer放到Controller里面去
	c := &Controller{
		namespace: namespace, logger: logger, informer: informer, lister: observed.Lister(), writer: writer,
		queue: workqueue.NewTypedRateLimitingQueue(workqueue.NewTypedItemExponentialFailureRateLimiter[string](100*time.Millisecond, 30*time.Second)),
	}
	// 这里的处理函数是，拿到事件如何更新自己CR的缓存
	// 更新资源缓存在operator的informer内部已经被简化了
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		// 我们只要注册怎么将事件放到后面的queue里面就好了
		AddFunc: c.enqueue,
		UpdateFunc: func(old, current any) {
			a, aok := old.(*unstructured.Unstructured)
			b, bok := current.(*unstructured.Unstructured)
			// status 写入不改变 generation；不让自己的进度记录触发紧密自循环。
			if !aok || !bok || a.GetUID() != b.GetUID() || a.GetGeneration() != b.GetGeneration() || !a.GetDeletionTimestamp().Equal(b.GetDeletionTimestamp()) {
				c.enqueue(current)
			}
		},
		DeleteFunc: c.enqueue,
	})
	if err != nil {
		c.queue.ShutDown()
		return nil, err
	}
	return c, nil
}

// enqueue stores only namespace/name. It handles delete tombstones as well;
// keeping entire event objects would reconcile stale desired state later.
func (c *Controller) enqueue(obj any) {
	key, err := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
	if err != nil {
		c.logger.Printf("[operator] invalid event metadata")
		return
	}
	ns, name, err := cache.SplitMetaNamespaceKey(key)
	if err != nil || ns != c.namespace || name == "" {
		return
	}
	c.queue.Add(key)
}

// Run first completes the initial LIST/cache synchronization, then consumes
// events. Cancellation stops the watcher and wakes a worker blocked on Get.
// A Controller instance is single-use: its queue cannot reopen after shutdown.
func (c *Controller) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	var checks []cache.InformerSynced
	for _, informer := range append([]cache.SharedIndexInformer{c.informer}, c.children...) {
		checks = append(checks, informer.HasSynced)
		workers.Add(1)
		go func() { defer workers.Done(); informer.RunWithContext(runCtx) }()
	}

	wake := context.AfterFunc(runCtx, c.queue.ShutDown)

	defer func() { cancel(); c.queue.ShutDown(); wake(); workers.Wait() }()
	syncCtx, stopSync := context.WithTimeout(runCtx, 30*time.Second)
	// 这还是首次的operator启动的同步先确认初始名单已经拿到，再开始消费工作队列。”
	// 这里等待的是 Operator 自己的资源缓存，不是等待 Threshold Pod Ready，更不是等待 Raft 达成多数派。
	synced := cache.WaitForCacheSync(syncCtx.Done(), checks...)
	stopSync()

	if !synced {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("initial ThresholdCluster cache sync failed (CR or watched children); check CRD installation and list/watch permissions")
	}

	c.logger.Printf("[operator] cache synced: namespace=%s mode=%s", c.namespace, c.mode())
	// 这就是消费事件，放入工作队列里面
	for c.processNext(runCtx) {

	}
	return nil
}

// processNext pairs every Get with Done. Success/NotFound clears retry state;
// failures requeue with bounded exponential delay rather than a busy loop.
func (c *Controller) processNext(ctx context.Context) bool {
	key, stopped := c.queue.Get()
	if stopped {
		return false
	}
	defer c.queue.Done(key)
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := c.reconcile(opCtx, key)
	cancel()
	// 如果任务已经完成了一定需要将数据从queue里面forget掉
	var pending interface{ RequeueAfter() time.Duration }
	if errors.As(err, &pending) && ctx.Err() == nil {
		c.queue.Forget(key)
		c.queue.AddAfter(key, pending.RequeueAfter())
		c.logger.Printf("[operator] coordination pending: key=%s stage=%v", key, err)
	} else if err == nil || ctx.Err() != nil {
		c.queue.Forget(key)
	} else {
		c.logger.Printf("[operator] reconcile failed: key=%s retry=%d error=%v", key, c.queue.NumRequeues(key)+1, err)
		// 这其实是加了一个重试逻辑，放到重试退避队列里面去了
		c.queue.AddRateLimited(key)
	}
	return true
}

// reconcile reads the informer's current local view, not the event snapshot.
// The view is eventually consistent, NOT a linearizable API Server read.
// Desired resource building and writing belong here, not in event handlers.
// Applying resource definitions is NOT proof of Pod readiness or Raft quorum.
func (c *Controller) reconcile(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ns, name, err := cache.SplitMetaNamespaceKey(key)
	if err != nil || ns != c.namespace || name == "" {
		return fmt.Errorf("invalid scoped resource key")
	}
	// LIST/WATCH updates the local cache. Looking up this key does not issue
	// another API request, even when multiple events have merged in the queue.
	obj, err := c.cachedCluster(ns, name)
	if apierrors.IsNotFound(err) {
		c.logger.Printf("[operator] observed absence: key=%s action=none", key)
		return nil
	}
	if err != nil {
		return err
	}
	if obj.GetDeletionTimestamp() != nil {
		c.logger.Printf("[operator] observed deletion: key=%s action=none", key)
		return nil
	}
	if c.plane != nil {
		if err := c.plane.ReconcileControlPlane(ctx, obj); err != nil {
			return err
		}
		c.queue.AddAfter(key, 30*time.Second)
		return nil
	}
	// 观测模式
	if c.writer == nil && c.runtime == nil && c.lifecycle == nil {
		c.logger.Printf("[operator] observed cluster: key=%s generation=%d resource_version=%s action=none", key, obj.GetGeneration(), obj.GetResourceVersion())
		return nil
	}
	if c.runtime == nil {
		// 虽然可以启动实例，但是因为operator没有配置证书没法访问集群
		apps, _, err := unstructured.NestedSlice(obj.Object, "spec", "runtime", "apps")
		if err != nil || len(apps) > 0 {
			return fmt.Errorf("CR 声明了动态 App，但本实例未配置 -runtime-credentials")
		}
	}
	// 如果有开启协调者会走到协调者负责的协调循环
	if c.lifecycle != nil {
		if err := c.lifecycle.Reconcile(ctx, obj); err != nil {
			return err
		}
		if c.runtime != nil {
			if err := c.runtime.Reconcile(ctx, obj); err != nil {
				return err
			}
		}
		c.queue.AddAfter(key, 30*time.Second)
		return nil
	}
	// 虽然不能改变K8S的资源但是网关的配置依然是需要reconcile的
	if c.writer == nil {
		if err := c.runtime.Reconcile(ctx, obj); err != nil {
			return err
		}
		c.logger.Printf("[operator] runtime reconciled: key=%s generation=%d", key, obj.GetGeneration())
		c.queue.AddAfter(key, 30*time.Second)
		return nil
	}
	// ====================后面这条路径是不进行membership的路径=======================
	// CR 从缓存读取；公共配置由 Prepare 读取并派生三份节点 YAML。
	// 生成 ConfigMap 与工作负载属于期望状态，Ensure 才提交资源修改。
	desired, err := c.writer.Prepare(ctx, obj)
	if err != nil {
		return err
	}
	// 现在根据父资源的定义，去对比子资源（比如service、pvc、statefulset）的内容，如果需要改变，就发送patch到我们的apiserver，从而去驱动其他的子资源informer的控制循环
	if err := c.writer.Ensure(ctx, obj, desired); err != nil {
		return err
	}
	if c.runtime != nil {
		if err := c.runtime.Reconcile(ctx, obj); err != nil {
			return err
		}
		c.logger.Printf("[operator] runtime reconciled: key=%s generation=%d", key, obj.GetGeneration())
	}
	c.logger.Printf("[operator] resources ensured: key=%s generation=%d resources=%d rollout=manual", key, obj.GetGeneration(), len(desired))
	// 事件之外保留低频复查，也能跟进没有 Kubernetes 事件的外部状态变化。
	c.queue.AddAfter(key, 30*time.Second)
	return nil
}

func (c *Controller) mode() string {
	if c.plane != nil {
		return "manage-control-plane"
	}
	if c.lifecycle != nil {
		return "coordinate-members-and-runtime"
	}
	if c.runtime != nil {
		if c.writer == nil {
			return "manage-runtime"
		}
		return "manage-resources-and-runtime"
	}
	if c.writer == nil {
		return "observe-only"
	}
	return "manage-resources"
}

// cachedCluster returns our own copy. Informer objects are shared read-only
// state; future planning/defaulting must never mutate those shared objects.
func (c *Controller) cachedCluster(namespace, name string) (*unstructured.Unstructured, error) {
	obj, err := c.lister.ByNamespace(namespace).Get(name)
	if err != nil {
		return nil, err
	}
	cluster, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("unexpected ThresholdCluster cache object type")
	}
	return cluster.DeepCopy(), nil
}
