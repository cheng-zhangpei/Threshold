// operator observes by default. Explicit -apply coordinates child resources;
// it never installs the CRD; explicit -membership coordinates Raft membership.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"

	"Threshold/operator/internal/controller"
	"Threshold/operator/internal/kubeaccess"
	"Threshold/operator/internal/lifecycle"
	"Threshold/operator/internal/observation"
	"Threshold/operator/internal/resources"
	"Threshold/operator/internal/runtimepolicy"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func main() {
	path := flag.String("kubeconfig", "", "explicit local kubeconfig; mutually exclusive with -in-cluster")
	inCluster := flag.Bool("in-cluster", false, "use mounted ServiceAccount identity inside a Kubernetes Pod")
	namespace := flag.String("namespace", "", "namespace to observe (required)")
	apply := flag.Bool("apply", false, "enable resource writes; run only one writable instance")
	plane := flag.Bool("control-plane-only", false, "仅管理独立控制面 Deployment 与 Service；不操作网关或成员")
	runtimeRoot := flag.String("runtime-credentials", "", "显式启用动态 App 协调；凭据根目录，支持配合 -apply 或仅管理运行中策略")
	membership := flag.Bool("membership", false, "逐成员协调 Raft 与 Pod；必须同时配置 -apply 和 -runtime-credentials")
	discover := flag.Bool("publish-endpoints", false, "发布集群内 Mode3 地址到 CR status；需要 -membership 和新版 CRD")
	flag.Parse()
	if *plane && (*apply || *membership || *discover || *runtimeRoot != "") {
		log.Fatal("-control-plane-only is exclusive")
	}
	if *discover && !*membership {
		log.Fatal("-publish-endpoints requires -membership")
	}
	logger := log.New(os.Stdout, "", log.LstdFlags)
	if *membership && (!*apply || *runtimeRoot == "") {
		logger.Fatal("[operator] membership requires -apply and -runtime-credentials")
	}
	// 这个加载的是授权文件
	cfg, err := kubeaccess.LoadOperator(*path, *inCluster)
	if err != nil {
		logger.Fatalf("[operator] config: %v", err)
	}
	// 两种身份都保留 CA/服务端名称校验；绕过环境代理并拒绝重定向，
	// 避免将证书或 ServiceAccount Token 带到另一个端点。
	// Watch 不套用 clustercheck 的短 HTTP 超时，单轮 reconcile 仍有独立预算。
	cfg = rest.CopyConfig(cfg)
	cfg.UserAgent = "threshold-operator"
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		logger.Fatal("[operator] cannot create verified TLS transport")
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer hc.CloseIdleConnections()
	// 这就是访问K8S集群的client
	client, err := dynamic.NewForConfigAndClient(cfg, hc)
	if err != nil {
		logger.Fatal("[operator] cannot create Kubernetes client")
	}
	// 创建我们的controller
	var writer controller.ResourceWriter
	var resourceWriter *resources.Writer
	var observed *observation.Cache
	mode := "observe-only"
	// 只有apply模式下我们才可以真正意义上在后面去build资源
	if *apply {
		observed = observation.New(client, *namespace)
		resourceWriter = resources.NewWriter(client)
		resourceWriter.Observed = observed
		writer = resourceWriter
		mode = "manage-resources"
	}
	// policy 是实际的协调者
	var policy controller.RuntimeReconciler
	if *runtimeRoot != "" {
		policy = &runtimepolicy.Reconciler{Client: client, Connector: &runtimepolicy.GRPCConnector{Root: *runtimeRoot}}
		if *apply {
			mode = "manage-resources-and-runtime"
		} else {
			mode = "manage-runtime"
		}
	}
	c, err := controller.NewWithRuntime(client, *namespace, logger, writer, policy)
	if *plane && err == nil {
		observed = observation.NewControlPlane(client, *namespace)
		w := resources.NewWriter(client)
		w.Observed = observed
		c.ManageControlPlane(w)
		mode = "manage-control-plane"
	}
	if *membership {
		// 这是如果开启协调器的选项
		coordinator := &lifecycle.Reconciler{Client: client, Observed: observed, Writer: resourceWriter, Connector: &runtimepolicy.GRPCConnector{Root: *runtimeRoot}, PublishEndpoints: *discover}
		c, err = controller.NewWithCoordinator(client, *namespace, logger, coordinator, policy)
		mode = "coordinate-members-and-runtime"
	}
	if err != nil {
		logger.Fatalf("[operator] startup: %v", err)
	}
	if observed != nil {
		if err := c.WatchChildren(observed); err != nil {
			logger.Fatalf("[operator] child watches: %v", err)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	logger.Printf("[operator] starting: namespace=%s mode=%s", *namespace, mode)
	// 运行syncLoop 开始监听我们的Threshold的集群状态
	if err := c.Run(ctx); err != nil {
		logger.Fatalf("[operator] stopped: %v", err)
	}
	logger.Println("[operator] stopped cleanly")
}
