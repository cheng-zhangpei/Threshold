package resources

import (
	"bytes"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const maxBootstrapBytes = 256 * 1024

// BuildWithBootstrap 保留用户的公共配置，覆盖 Operator 负责的启动布局。
// 输入与生成结果分开，不能把外部 ConfigMap 接管为 Operator 子资源。
// 这里只生成三节点初始启动配置，不调用网关控制面，也不执行 Raft ConfChange。
func BuildWithBootstrap(cr *unstructured.Unstructured, source *core.ConfigMap) ([]Object, error) {
	return buildWithLayout(cr, source, 3, []uint64{1, 2, 3}, false)
}

// BuildBootstrapLayout 将稳定 Pod 序号映射到不可复用的 Raft ID。新增成员
// 用 Join 启动；同序号缩容再扩容时使用新 ID 和新数据子目录，保留旧 PVC 数据。
func BuildBootstrapLayout(cr *unstructured.Unstructured, source *core.ConfigMap, count int, ids []uint64) ([]Object, error) {
	return buildWithLayout(cr, source, count, ids, true)
}
func buildWithLayout(cr *unstructured.Unstructured, source *core.ConfigMap, count int, ids []uint64, coordinated bool) ([]Object, error) {
	builder := func(c *unstructured.Unstructured) ([]Object, error) {
		if coordinated {
			return BuildLayout(c, count, len(ids))
		}
		return Build(c)
	}
	// 复用已有校验，再给镜像/存储/凭据等错误提前返回，不访问外部系统。
	if _, err := builder(cr); err != nil {
		return nil, err
	}
	ref, _, _ := unstructured.NestedString(cr.Object, "spec", "configMapName")
	if source == nil || source.Name != ref || source.Namespace != cr.GetNamespace() || source.DeletionTimestamp != nil {
		return nil, fmt.Errorf("same-namespace bootstrap ConfigMap required")
	}
	generatedName := cr.GetName() + "-config"
	if source.Name == generatedName {
		return nil, fmt.Errorf("bootstrap input must not reference generated ConfigMap")
	}
	base, rules := source.Data["server.yaml"], source.Data["router_rules.yaml"]
	if len(base) == 0 || len(rules) == 0 || len(base)+len(rules) > maxBootstrapBytes {
		return nil, fmt.Errorf("bootstrap requires bounded server.yaml and router_rules.yaml")
	}
	// 提前检查路由规则确实是单文档 YAML；实际规则语义仍由网关 RouterV2 校验。
	if _, err := parseBootstrap(rules); err != nil {
		return nil, fmt.Errorf("invalid router_rules.yaml")
	}
	data := map[string]string{"router_rules.yaml": rules}
	// 我们这里讲一份sever.yaml解析为了三份（后续会拓展为自适应）
	seen := map[uint64]bool{}
	for i, id := range ids {
		if id == 0 || seen[id] || (i < 3 && id != uint64(i+1)) {
			return nil, fmt.Errorf("invalid member ID layout")
		}
		seen[id] = true
	}
	for ordinal := range ids {
		// 每次重新解析，避免一个节点的修改污染另一个节点或输入对象；保留未接管字段。
		cfg, err := parseBootstrap(base)
		if err != nil {
			return nil, err
		}
		if err := configureNode(cfg, cr, ordinal); err != nil {
			return nil, err
		}
		d := cfg["distributed"].(map[string]any)
		r := d["raft"].(map[string]any)
		r["id"], r["join"] = ids[ordinal], ids[ordinal] > 3
		peers := map[uint64]string{}
		for i, id := range ids {
			peers[id] = fmt.Sprintf("%s-%d.%s-peer:7001", cr.GetName(), i, cr.GetName())
		}
		r["peers"] = peers
		if ids[ordinal] > 3 {
			base := fmt.Sprintf("./data/members/%d", ids[ordinal])
			cfg["fingerprint"].(map[string]any)["db_path"] = base + "/fingerprint.db"
			cfg["wal_dir"] = base + "/wal"
			cfg["portrait"].(map[string]any)["db_path"] = base + "/portrait.db"
			d["data_dir"] = base + "/raft"
		}
		raw, err := yaml.Marshal(cfg)
		if err != nil {
			return nil, fmt.Errorf("cannot encode node bootstrap")
		}
		data[fmt.Sprintf("%s-%d.yaml", cr.GetName(), ordinal)] = string(raw)
	}
	// YAML 重新编码可能扩张内容；额外检查生成总量，为 API 元数据留出余量。
	// 不能只凭输入上限就宣称输出一定低于 ConfigMap 的 1 MiB 限制。
	total := 0
	for key, value := range data {
		total += len(key) + len(value)
	}
	if total > 900*1024 {
		return nil, fmt.Errorf("generated bootstrap ConfigMap exceeds size budget")
	}
	// StatefulSet 引用生成的 ConfigMap，而 CR 继续引用用户的公共模板。
	// 只改副本，不把派生引用写回 CR，也不改变原输入的 spec。
	derived := cr.DeepCopy()
	if err := unstructured.SetNestedField(derived.Object, generatedName, "spec", "configMapName"); err != nil {
		return nil, err
	}
	children, err := builder(derived)
	if err != nil {
		return nil, err
	}
	config := &core.ConfigMap{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}, ObjectMeta: metav1.ObjectMeta{
		Name: generatedName, Namespace: cr.GetNamespace(), OwnerReferences: children[0].Desired.GetOwnerReferences(), Labels: children[0].Desired.GetLabels(),
	}, Data: data}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(config)
	if err != nil {
		return nil, err
	}
	unstructured.RemoveNestedField(raw, "metadata", "creationTimestamp")
	// 配置排在前面：先发布节点文件，再创建引用它的工作负载；不是跨资源事务。
	return append([]Object{{Resource: schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}, Desired: &unstructured.Unstructured{Object: raw}}}, children...), nil
}

// parseBootstrap 拒绝重复键、非映射根和多文档，避免配置含义不明确。
// 不在错误中附带输入正文，公共模板也不应包含明文私钥或认证密钥。
func parseBootstrap(text string) (map[string]any, error) {
	decoder := yaml.NewDecoder(bytes.NewBufferString(text))
	var cfg map[string]any
	if err := decoder.Decode(&cfg); err != nil || cfg == nil {
		return nil, fmt.Errorf("invalid single-document bootstrap YAML")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("bootstrap YAML must contain exactly one document")
	}
	return cfg, nil
}

// section 保留原映射；字段错写成标量时拒绝，不悄悄丢掉用户配置。
func section(root map[string]any, key string) (map[string]any, error) {
	value, exists := root[key]
	if !exists {
		child := map[string]any{}
		root[key] = child
		return child, nil
	}
	child, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bootstrap section %s must be a mapping", key)
	}
	return child, nil
}

func defaults(root map[string]any, key string, value any) {
	if _, exists := root[key]; !exists {
		root[key] = value
	}
}

// configureNode 中强制赋值的字段属于部署布局，其余字段仅缺省补齐。
// 两种业务入口和基础安全入口是本版部署要求；用户显式关闭时拒绝，而不是替用户打开。
// 这个配置里面其实全部都是我们Threshold的锁提供的启动参数
func configureNode(cfg map[string]any, cr *unstructured.Unstructured, ordinal int) error {
	grpc, err := section(cfg, "grpc")
	if err != nil {
		return err
	}
	direct, err := section(cfg, "direct_connect")
	if err != nil {
		return err
	}
	router, err := section(cfg, "router")
	if err != nil {
		return err
	}
	security, err := section(cfg, "security_runtime")
	if err != nil {
		return err
	}
	for _, part := range []map[string]any{direct, router, security} {
		defaults(part, "enabled", true)
		if part["enabled"] != true {
			return fmt.Errorf("initial bootstrap requires direct_connect, router and security_runtime enabled")
		}
	}
	grpc["listen_addr"], direct["listen_addr"] = "0.0.0.0:50051", "0.0.0.0:8443"
	direct["cert_file"], direct["key_file"], direct["ca_cert_file"] = "./data/certs/server.crt", "./data/certs/server.key", "./data/ca/ca.crt"
	router["r2_config"] = "/etc/threshold/router_rules.yaml"
	// 缺省走动态密钥；显式 mTLS/动态认证选择、轮换窗口和资源预算保留。
	// 只绑定环境变量名，密钥内容仍由已有 SecretKeyRef 注入。
	for _, ingress := range []map[string]any{grpc, direct} {
		dynamic, err := section(ingress, "dynamic_key")
		if err != nil {
			return err
		}
		defaults(dynamic, "enabled", true)
		dynamic["master_secret_env"] = "THRESHOLD_MASTER_SECRET"
	}
	fingerprint, err := section(cfg, "fingerprint")
	if err != nil {
		return err
	}
	fingerprint["db_path"] = "./data/fingerprint.db"
	cfg["wal_dir"] = "./data/wal"
	portrait, err := section(cfg, "portrait")
	if err != nil {
		return err
	}
	portrait["db_path"] = "./data/portrait.db"
	distributed, err := section(cfg, "distributed")
	if err != nil {
		return err
	}
	distributed["enabled"], distributed["node_id"], distributed["data_dir"] = true, fmt.Sprintf("%s-%d", cr.GetName(), ordinal), "./data/raft"
	raft, err := section(distributed, "raft")
	if err != nil {
		return err
	}
	raft["enabled"], raft["id"], raft["join"] = true, ordinal+1, false
	// UID 在同一 CR 重启时稳定、同名重建时不同；不同集群不能误用一个共识组身份。
	raft["group_id"] = "threshold-" + string(cr.GetUID())
	raft["listen"], raft["health_listen"], raft["secret_env"] = "0.0.0.0:7001", "0.0.0.0:7002", "THRESHOLD_RAFT_SECRET"
	raft["cert_file"], raft["key_file"], raft["ca_file"] = "./data/certs/peer.crt", "./data/certs/peer.key", "./data/certs/peer-ca.crt"
	raft["allow_loopback_plaintext"] = false
	defaults(raft, "tick_ms", 100)
	defaults(raft, "peer_timeout_ms", 5000)
	peers := map[int]string{}
	for member := 0; member < 3; member++ {
		peers[member+1] = fmt.Sprintf("%s-%d.%s-peer:7001", cr.GetName(), member, cr.GetName())
	}
	raft["peers"] = peers
	return nil
}
