// Package resources 将 ThresholdCluster 声明转换成期望的 Kubernetes 资源。
// 本包的生成逻辑不访问 API Server，不创建资源，也不修改传入的 CR。
package resources

import (
	"fmt"
	"regexp"
	"strings"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Spec 只承接部署声明：镜像、启动配置引用、凭据引用和每节点存储。
// spec.runtime.apps 由 runtimepolicy 独立解析，经网关控制面提交，不用于生成 Pod。
type Spec struct {
	Image                 string `json:"image"`
	Replicas              *int32 `json:"replicas,omitempty"`
	ConfigMapName         string `json:"configMapName"`
	TLSSecretName         string `json:"tlsSecretName"`
	CredentialsSecretName string `json:"credentialsSecretName"`
	Storage               struct {
		Size             string  `json:"size"`
		StorageClassName *string `json:"storageClassName,omitempty"`
	} `json:"storage"`
}

// Object 把资源的 API 定位信息与期望对象放在一起，交给 Writer 协调。
// Desired 是待提交的期望定义，不是当前集群里的实际对象。
type Object struct {
	Resource schema.GroupVersionResource
	Desired  *unstructured.Unstructured
}

// Build 依据 CR 生成两个 Service 和一个 StatefulSet，不产生部署副作用。
// Headless Service 用于 Raft 寻址，NodePort Service 用于业务入口；
// StatefulSet 为每个 Pod 保留稳定名称，并根据名称选择配置、证书和独立 PVC。
// 这里只引用 ConfigMap/Secret，不生成证书或读取密钥；引用存在与否、配置内容
// 是否正确，以及 Pod/Raft 是否可用，仍需后续部署验证。
func Build(cr *unstructured.Unstructured) ([]Object, error) {
	return build(cr, 3, 3, false)
}

// BuildLayout 只供成员协调者使用。replicas 是本步允许存在的 Pod 数，slots 是
// 已登记布局的配置/证书数；二者可相差一，先备好文件再增加一个 Pod。
func BuildLayout(cr *unstructured.Unstructured, replicas, slots int) ([]Object, error) {
	return build(cr, replicas, slots, true)
}
func build(cr *unstructured.Unstructured, count, slots int, coordinated bool) ([]Object, error) {
	if count < 3 || count > 9 || slots < count || slots > count+1 || slots > 9 {
		return nil, fmt.Errorf("invalid staged Pod layout")
	}
	if cr == nil || cr.GetAPIVersion() != "threshold.io/v1alpha1" || cr.GetKind() != "ThresholdCluster" || cr.GetUID() == "" {
		return nil, fmt.Errorf("persisted ThresholdCluster with UID required")
	}
	name, ns := cr.GetName(), cr.GetNamespace()
	if len(validation.IsDNS1123Label(name)) != 0 || len(name) > 50 || len(validation.IsDNS1123Label(ns)) != 0 {
		return nil, fmt.Errorf("cluster name must be a DNS label of at most 50 characters; valid namespace required")
	}
	var spec Spec
	raw, ok, err := unstructured.NestedMap(cr.Object, "spec")
	if err != nil || !ok {
		return nil, fmt.Errorf("cluster spec required")
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &spec); err != nil {
		return nil, fmt.Errorf("invalid cluster spec types")
	}
	if spec.Image == "" || len(spec.Image) > 2048 || strings.ContainsAny(spec.Image, " \t\r\n") {
		return nil, fmt.Errorf("nonempty image reference without whitespace required")
	}
	if spec.Replicas != nil && (!coordinated && *spec.Replicas != 3 || coordinated && (*spec.Replicas < 3 || *spec.Replicas > 9 || *spec.Replicas%2 == 0)) {
		return nil, fmt.Errorf("only three initial voters supported; scaling is not a Pod-count update")
	}
	for _, ref := range []string{spec.ConfigMapName, spec.TLSSecretName, spec.CredentialsSecretName} {
		if len(validation.IsDNS1123Subdomain(ref)) != 0 {
			return nil, fmt.Errorf("valid same-namespace configuration/secret references required")
		}
	}
	if !regexp.MustCompile(`^[1-9][0-9]*(Mi|Gi|Ti)$`).MatchString(spec.Storage.Size) {
		return nil, fmt.Errorf("storage size must be a positive whole Mi/Gi/Ti quantity")
	}
	size, err := resource.ParseQuantity(spec.Storage.Size)
	if err != nil {
		return nil, fmt.Errorf("invalid storage quantity")
	}
	if sc := spec.Storage.StorageClassName; sc != nil && *sc != "" && len(validation.IsDNS1123Subdomain(*sc)) != 0 {
		return nil, fmt.Errorf("invalid storage class")
	}

	// Service、StatefulSet selector 和 Pod 标签必须一致；集群名称参与选择，
	// 避免同一命名空间内的两个 ThresholdCluster 把彼此的 Pod 当成后端。
	labels := map[string]string{"app.kubernetes.io/name": "threshold", "threshold.io/cluster": name}
	// 子资源属于这一次 CR 的 UID，而不只是属于同名 CR。删除后同名重建会有新 UID。
	// Controller=true 标记控制器归属；BlockOwnerDeletion=false 不要求子资源阻塞
	// 父对象删除。此引用不是数据保留策略，PVC 的保留在下方单独声明。
	controlled, blockDeletion := true, false
	owner := metav1.OwnerReference{APIVersion: cr.GetAPIVersion(), Kind: cr.GetKind(), Name: name, UID: cr.GetUID(), Controller: &controlled, BlockOwnerDeletion: &blockDeletion}
	metadata := func(n string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: n, Namespace: ns, Labels: labels, OwnerReferences: []metav1.OwnerReference{owner}}
	}
	// Raft 需要寻址到具体成员，不能把 peer 消息随机分配给某个 Pod。
	// Headless Service 不分配虚拟 ClusterIP，配合 StatefulSet 的稳定名称提供
	// <name>-N.<name>-peer 寻址。PublishNotReadyAddresses=true 让未 Ready 的
	// 成员也能被发现，否则“形成多数派才 Ready”可能与“Ready 才发布地址”互相等待。
	// 发布地址不代表允许业务；peer 仍须通过 mTLS 和 Raft 传输校验。
	peer := &core.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: metadata(name + "-peer"), Spec: core.ServiceSpec{
		ClusterIP: core.ClusterIPNone, PublishNotReadyAddresses: true, Selector: labels,
		Ports: []core.ServicePort{{Name: "raft", Port: 7001, Protocol: core.ProtocolTCP, TargetPort: intstr.FromInt32(7001)}},
	}}
	// 业务入口使用 NodePort，节点侧端口由 API Server 分配，不在这里固定。
	// 只暴露 Mode2/Mode3 的 50051/8443，不把 Raft 7001、健康 7002 放到这个入口。
	// 此处不保证虚拟机外可达，仍取决于节点网络、防火墙及实际集群部署。
	client := &core.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: metadata(name + "-client"), Spec: core.ServiceSpec{
		Type: core.ServiceTypeNodePort, Selector: labels,
		Ports: []core.ServicePort{
			{Name: "mode2", Port: 50051, Protocol: core.ProtocolTCP, TargetPort: intstr.FromInt32(50051)},
			{Name: "mode3", Port: 8443, Protocol: core.ProtocolTCP, TargetPort: intstr.FromInt32(8443)},
		},
	}}
	// 一个 StatefulSet 共用同一 Pod 模板，所以把三个节点的配置/证书预先投影。
	// 运行时再用 POD_NAME 选自己的 YAML 和证书目录，不需要为每节点构建镜像。
	// Secret 中仍保存全部节点材料，不应把这当成不同节点间的独立信任域。
	var certItems []core.KeyToPath
	var configItems []core.KeyToPath
	for i := 0; i < slots; i++ {
		pod := fmt.Sprintf("%s-%d", name, i)
		configItems = append(configItems, core.KeyToPath{Key: pod + ".yaml", Path: pod + ".yaml"})
		for _, file := range []string{"server.crt", "server.key", "peer.crt", "peer.key"} {
			certItems = append(certItems, core.KeyToPath{Key: pod + "." + file, Path: pod + "/" + file})
		}
		// 每节点使用各自的 peer 叶子证书/私钥，共享 peer CA 信任根。
		// SAN 必须匹配实际 peer DNS；生成路径不能代替证书内容校验。
		certItems = append(certItems, core.KeyToPath{Key: "peer-ca.crt", Path: pod + "/peer-ca.crt"})
	}
	configItems = append(configItems, core.KeyToPath{Key: "router_rules.yaml", Path: "router_rules.yaml"})
	// 当前只支持三个初始 voter；Pod 数与 Raft 成员变更必须分别协调，不能通过
	// 随意修改 replicas 来扩缩容。10001 与已测试的 Server 镜像运行身份一致。
	// Secret 文件 0440 允许所有者/授权组读取、不允许容器修改；宽限期为 60 秒。
	replicas, uid, secretMode, grace := int32(count), int64(10001), int32(0440), int64(60)
	no, yes := false, true
	// 使用 HTTP 探针访问 Pod 的健康端口，避免依赖 scratch 镜像中不存在的 curl/shell。
	// 通常每 5 秒探测，单次最多等 2 秒，连续 3 次失败才认定失败，减少瞬时抖动误判。
	// 这些是初始部署参数，不是经过大规模负载测试确定的生产调优结论。
	probe := func(path string) *core.Probe {
		return &core.Probe{ProbeHandler: core.ProbeHandler{HTTPGet: &core.HTTPGetAction{Path: path, Port: intstr.FromInt32(7002)}}, PeriodSeconds: 5, TimeoutSeconds: 2, FailureThreshold: 3}
	}
	// startup 只检查进程存活，不要求多数派 Ready；按 2 秒/60 次给出约 120 秒
	// 的初始容忍窗口（不是严格墙钟上限）。成功前 Kubernetes 暂不执行
	// liveness/readiness，避免启动恢复稍慢就被 liveness 反复重启。
	startup := probe("/health/live")
	startup.PeriodSeconds = 2
	startup.FailureThreshold = 60
	// StatefulSet 负责稳定 Pod 名称和逐 Pod PVC，Raft 选主/成员身份仍由网关负责。
	// 下列策略刻意偏保守：并行启动形成多数派，但不自动滚动升级、不自动扩容卷。
	// 初版未强制跨节点反亲和/拓扑分散，便于单节点 minikube 验证；三个 Pod 可以
	// 落在同一节点，因此不能据此宣称具备物理节点级容错。生产调度策略需后续单独定义。
	stateful := &apps.StatefulSet{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "StatefulSet"}, ObjectMeta: metadata(name), Spec: apps.StatefulSetSpec{
		// 固定三副本；实际 voter 信息还必须由每节点 YAML 正确指定。
		Replicas: &replicas,
		// 与上方 Headless Service 对应，组成每节点稳定 DNS；它不是业务负载均衡入口。
		ServiceName: peer.Name,
		// 默认 OrderedReady 会等待 Pod-0 Ready 才创建 Pod-1；三节点 Raft 的
		// Pod-0 可能在等待多数派，因而选 Parallel 让三成员都获得启动机会。
		// 并行创建只解决编排等待，不能保证调度成功、网络可达或共识已经建立。
		PodManagementPolicy: apps.ParallelPodManagement,
		// selector 必须匹配 Pod 标签；创建后不能随意修改，Writer 会拒绝身份迁移。
		Selector: &metav1.LabelSelector{MatchLabels: labels},
		// OnDelete：模板/镜像更新不自动替换已有 Pod；Pod 被外部删除后才按新模板重建。
		// 避免尚未实现受控升级时，模板变化就触发节点重启。它不是“完成了升级”：
		// 将来需检查多数派、逐节点更换并验证恢复；当前 Operator 不主动删 Pod。
		UpdateStrategy: apps.StatefulSetUpdateStrategy{Type: apps.OnDeleteStatefulSetStrategyType},
		// 两个 Retain 分别覆盖删除 StatefulSet 和减少 Pod 数时的 PVC 生命周期。
		// 这样误删工作负载不会顺便删除 Raft 数据，但管理员显式删除 PVC、删除命名
		// 空间或存储故障仍可能丢数据；Retain 不是备份，也不代表当前支持 Raft 缩容。
		PersistentVolumeClaimRetentionPolicy: &apps.StatefulSetPersistentVolumeClaimRetentionPolicy{WhenDeleted: apps.RetainPersistentVolumeClaimRetentionPolicyType, WhenScaled: apps.RetainPersistentVolumeClaimRetentionPolicyType},
		// 模板 data 为各 Pod 分别生成 data-<name>-N PVC，而不是三个成员共享一个卷。
		// 每个成员自己的 BoltDB/WAL/Raft 状态须独立；即使底层存储支持共享写入也不能共享。
		// ReadWriteOnce 表示单节点读写挂载，不是“只能一个 Pod 使用”的安全锁。
		// size 是每份 PVC 的容量；StorageClass nil 用默认类，指向空字符串则不选类。
		// UID 标签区分同名 CR 的不同实例；Writer 拒绝新 UID 自动接管保留的旧卷。
		// 当前不执行 PVC 扩容/替换；StorageClass 或容量变更交由 Writer 显式拒绝。
		VolumeClaimTemplates: []core.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: "data", Labels: map[string]string{"threshold.io/cluster-uid": string(cr.GetUID())}}, Spec: core.PersistentVolumeClaimSpec{AccessModes: []core.PersistentVolumeAccessMode{core.ReadWriteOnce}, StorageClassName: spec.Storage.StorageClassName, Resources: core.VolumeResourceRequirements{Requests: core.ResourceList{core.ResourceStorage: size}}}}},
		Template: core.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: core.PodSpec{
			// 网关进程不需要调用 Kubernetes API，禁用默认 ServiceAccount Token 挂载，
			// 避免应用漏洞额外暴露集群访问凭据。这不影响独立 Operator 自己的 API 访问。
			AutomountServiceAccountToken: &no,
			// Pod 终止时先发 SIGTERM，给 Server 停接新连接、清理会话/共识/持久化的机会。
			// 宽限期结束后仍可能被强制终止；这不保证所有业务会话完成，也不保证永不选主。
			TerminationGracePeriodSeconds: &grace,
			// 镜像以 UID/GID 10001 运行，不靠 root 修改卷权限；fsGroup 为可写挂载提供组权限。
			// 具体权限处理依赖卷类型/CSI 驱动，真实集群仍须验证，不是设置字段后必然可写。
			SecurityContext: &core.PodSecurityContext{RunAsUser: &uid, RunAsGroup: &uid, RunAsNonRoot: &yes, FSGroup: &uid},
			// 单容器运行网关。IfNotPresent 复用节点已缓存镜像，减少重复下载；因此应使用
			// 不可变 digest/版本标签，不能把改写同名标签当成可靠升级。工作目录保持镜像约定，
			// 让 Server 中 ./data/...、./log/... 相对路径指向下方的可写挂载。
			Containers: []core.Container{{Name: "server", Image: spec.Image, ImagePullPolicy: core.PullIfNotPresent, WorkingDir: "/var/lib/threshold",
				// kubelet 根据已定义的 POD_NAME 展开参数，不执行 shell；三个 Pod 分别读取
				// <name>-0/1/2.yaml。ConfigMap 内容被更新不等于 Server 启动配置自动热重载。
				Args: []string{"-config", "/etc/threshold/$(POD_NAME).yaml"},
				// 根文件系统只读、禁止提权、移除 capabilities；业务写入只能落到声明的卷。
				// 这些约束减少容器权限，不代替应用认证、网络隔离或完整的 Pod 安全策略。
				SecurityContext: &core.SecurityContext{AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes, Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}}},
				Env: []core.EnvVar{
					// Downward API 读取自身名称，供 YAML 参数与证书 subPathExpr 共同选择节点。
					// fieldRef 是原子字段。显式声明 API Server 的 v1 默认值，避免
					// 再次 apply 时把已默认化的对象误认为需要清空/变更。
					{Name: "POD_NAME", ValueFrom: &core.EnvVarSource{FieldRef: &core.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.name"}}},
					// 只声明 Secret 引用，不在 CR/模板写入密钥值。环境变量在容器启动时注入，
					// Secret 更新不会修改已运行进程的环境，需要后续受控重建/轮换流程。
					{Name: "THRESHOLD_MASTER_SECRET", ValueFrom: &core.EnvVarSource{SecretKeyRef: &core.SecretKeySelector{LocalObjectReference: core.LocalObjectReference{Name: spec.CredentialsSecretName}, Key: "THRESHOLD_MASTER_SECRET"}}},
					{Name: "THRESHOLD_RAFT_SECRET", ValueFrom: &core.EnvVarSource{SecretKeyRef: &core.SecretKeySelector{LocalObjectReference: core.LocalObjectReference{Name: spec.CredentialsSecretName}, Key: "THRESHOLD_RAFT_SECRET"}}},
				},
				// containerPort 是端口声明，不会自行开放防火墙，也不会保证进程监听了它。
				// 服务监听地址、peer mTLS 和健康地址仍须与挂载的节点 YAML 保持一致。
				Ports: []core.ContainerPort{{Name: "mode2", ContainerPort: 50051}, {Name: "mode3", ContainerPort: 8443}, {Name: "raft", ContainerPort: 7001}, {Name: "health", ContainerPort: 7002}},
				// startup/liveness 判断进程能否存活，readiness 判断能否接受受保护业务。
				// 丢多数派可以 NotReady，但仍应 Live；不能用 readiness 来驱动 liveness 重启，
				// 否则分区时可能把本可恢复的节点全部重启。readiness 失败使业务 Service 停止
				// 将其作为就绪后端，但 peer Service 仍发布地址，方便重新加入共识通信。
				StartupProbe:   startup,
				LivenessProbe:  probe("/health/live"),
				ReadinessProbe: probe("/health/ready"),
				VolumeMounts: []core.VolumeMount{
					// data 使用每 Pod 独立 PVC；log 是临时卷，Pod 更换后本地日志不保留。
					{Name: "data", MountPath: "/var/lib/threshold/data"}, {Name: "log", MountPath: "/var/lib/threshold/log"},
					// 启动 YAML 与路由规则只读，容器不能通过改文件绕过声明；但内容正确性
					// 并不由这个挂载标记证明，仍需 Server 校验和部署测试。
					{Name: "config", MountPath: "/etc/threshold", ReadOnly: true},
					// 仅把自身名称对应的目录挂进容器。subPath 挂载不会自动接收 Secret 更新，
					// 证书轮换必须配合受控重建，不能仅修改 Secret 就宣称轮换完成。
					{Name: "certs", MountPath: "/var/lib/threshold/data/certs", SubPathExpr: "$(POD_NAME)", ReadOnly: true},
					// 保留 Server 固定读取 ./data/ca/ca.crt 的兼容路径；dynamic_key 模式不因
					// 挂了 CA 就变成 mTLS，实际客户端认证仍由网关 YAML 决定。
					{Name: "ca", MountPath: "/var/lib/threshold/data/ca", ReadOnly: true},
				},
			}},
			Volumes: []core.Volume{
				// 日志不参与共识，不占 Raft PVC；长期审计应另接 stdout/日志采集。
				// 当前未设置 emptyDir 大小或容器资源预算，不能把这一版当成完整资源防护。
				{Name: "log", VolumeSource: core.VolumeSource{EmptyDir: &core.EmptyDirVolumeSource{}}},
				// 明确列出必须的键；ConfigMap/Secret 缺失或缺键会阻止正常挂载启动，
				// 不回退到镜像内的开发 YAML、无证书或明文模式。
				{Name: "config", VolumeSource: core.VolumeSource{ConfigMap: &core.ConfigMapVolumeSource{LocalObjectReference: core.LocalObjectReference{Name: spec.ConfigMapName}, Items: configItems}}},
				{Name: "certs", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: spec.TLSSecretName, Items: certItems, DefaultMode: &secretMode}}},
				{Name: "ca", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: spec.TLSSecretName, Items: []core.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}}, DefaultMode: &secretMode}}},
			},
		}},
	}}
	var result []Object
	for _, pair := range []struct {
		gvr schema.GroupVersionResource
		obj runtime.Object
	}{
		{schema.GroupVersionResource{Version: "v1", Resource: "services"}, peer},
		{schema.GroupVersionResource{Version: "v1", Resource: "services"}, client},
		{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, stateful},
	} {
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(pair.obj)
		if err != nil {
			return nil, err
		}
		// status 由 Kubernetes 对应控制器维护，不放进我们的期望定义；创建时间也由
		// API Server 分配，避免 apply 无意声明这些服务端字段。
		delete(raw, "status")
		unstructured.RemoveNestedField(raw, "metadata", "creationTimestamp")
		result = append(result, Object{Resource: pair.gvr, Desired: &unstructured.Unstructured{Object: raw}})
	}
	return result, nil
}
