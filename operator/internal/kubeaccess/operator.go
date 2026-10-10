package kubeaccess

import (
	"fmt"
	"net/url"

	"k8s.io/client-go/rest"
)

// LoadOperator 显式选择身份来源，不能在一种身份加载失败后偷偷切换到另一种。
// 本地开发沿用受约束的客户端证书 kubeconfig；Pod 内使用 Kubernetes 挂载的
// ServiceAccount Token 和集群 CA，不需要复制管理员私钥进容器。
// 此入口只给 Operator 使用，clustercheck 的证书认证规则保持不变。
func LoadOperator(path string, inCluster bool) (*rest.Config, error) {
	return loadOperator(path, inCluster, rest.InClusterConfig)
}

// 分离加载函数仅为测试注入，不改变生产环境固定使用 InClusterConfig 的边界。
func loadOperator(path string, inCluster bool, load func() (*rest.Config, error)) (*rest.Config, error) {
	if inCluster && path != "" {
		return nil, fmt.Errorf("choose either -in-cluster or -kubeconfig, not both")
	}
	if !inCluster {
		return Load(path)
	}
	cfg, err := load()
	if err != nil {
		// 不打印底层凭据读取错误，避免暴露内容；不回退到宿主机 kubeconfig。
		return nil, fmt.Errorf("cannot load in-cluster ServiceAccount identity")
	}
	if err := validateServiceAccount(cfg); err != nil {
		return nil, err
	}
	// 保留 BearerTokenFile，由 client-go transport 负责刷新文件中的 Token。
	// 不能把 Token 复制成只有 BearerToken 的永久配置，否则失去文件轮换能力。
	return rest.CopyConfig(cfg), nil
}

func validateServiceAccount(cfg *rest.Config) error {
	if cfg == nil {
		return fmt.Errorf("in-cluster configuration required")
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("a direct HTTPS API server URL is required")
	}
	// InClusterConfig 在 CA 文件不可用时可能只记日志；本项目必须显式失败，
	// 不能让身份凭据在缺失集群信任配置时继续用于访问。
	if cfg.Insecure || (cfg.CAFile == "" && len(cfg.CAData) == 0) {
		return fmt.Errorf("verified cluster CA required for ServiceAccount access")
	}
	if cfg.BearerToken == "" || cfg.BearerTokenFile == "" {
		return fmt.Errorf("mounted ServiceAccount token required")
	}
	if cfg.ExecProvider != nil || cfg.AuthProvider != nil || cfg.Username != "" || cfg.Password != "" || cfg.CertFile != "" || len(cfg.CertData) != 0 || cfg.KeyFile != "" || len(cfg.KeyData) != 0 || cfg.Impersonate.UserName != "" || cfg.Impersonate.UID != "" || len(cfg.Impersonate.Groups) != 0 || len(cfg.Impersonate.Extra) != 0 {
		return fmt.Errorf("mixed or external identities are not permitted in ServiceAccount mode")
	}
	return nil
}
