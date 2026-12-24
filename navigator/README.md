# Navigator｜分配控制面与监控集群

客户端只需知道 Navigator 的地址和原始目标。Navigator 给它一个获准使用的控制面；客户端随后直连该控制面，通过 Watch 或 Delta ADS 获取网关列表，由 Gateway Manager 为每条新连接选节点。业务流量不经过 Navigator。

## 本地运行

从仓库根目录操作。复制 [example.yaml](example.yaml) 为本地配置，替换示例域名、端口及两个占位指纹。配置启动时读取，修改后重启。

- clusters：每个条目对应一个独立控制面。discovery 必须从客户端可达；Navigator 使用不同网络时可额外配置 watchAddress。discoveryName 和 gatewayName 分别是控制面与业务网关的证书校验名称。
- grants：设备叶证书指纹 + 原始目标 IPv4:端口精确匹配。region/zone 表示**实际后端**的位置，由管理员填写，不从 IP 猜测。省略位置时在同档候选中直接比较压力。只列出能为该目标提供等价路由与安全策略的集群。
- admins：仅允许这些叶证书读取监控。用 `openssl x509 -in device.crt -noout -fingerprint -sha256` 获取指纹，等号右边去冒号、转小写。换证须同步更新目录。
- 控制面启用 `-observe-load` 采集负载。各控制面须信任 Navigator 的 Watch 证书和获准设备；网关仍需独立认证授权。目录只管分配，不能阻止已知地址的直连。

```bash
go run ./cmd/threshold-navigator -config local.yaml -listen 127.0.0.1:9445 \
  -cert navigator.crt -key navigator.key -client-ca clients-ca.crt \
  -watch-ca discovery-ca.crt -watch-cert observer.crt -watch-key observer.key
```

示例要求 Navigator 证书包含 localhost DNS SAN。浏览器信任服务端 CA 并导入管理员客户端证书和私钥后访问 https://localhost:9445/ 。也可以分别验证：

```bash
curl --cacert roots.pem --cert admin.crt --key admin.key https://localhost:9445/api/monitor
curl --cacert roots.pem --cert device.crt --key device.key 'https://localhost:9445/api/assign?target=127.0.0.1:18080'
```

Linux 透明代理沿用原有 REDIRECT 规则；下方命令本身不修改规则。roots.pem 需要同时信任 Navigator、发现服务和网关。跨机器部署时改用可达的监听地址和匹配证书的域名。

```bash
go run ./cmd/threshold-transparent -target 127.0.0.1:18080 -navigator localhost:9445 \
  -ca roots.pem -cert device.crt -key device.key -discovery-protocol delta-ads
```

## 分配规则与故障边界

Navigator 为每个集群维护一条 Watch。Dashboard 每 5 秒读内存快照，不向每台网关发探针。覆盖率是有效样本数 / 已发布入口数；负载超过 15 秒不再参加汇总。压力取连接占用总数 / 总容量与流量总和 / 带宽预算总和的较大值，后者仅计入有带宽预算的节点。

1. 排除未授权、断流、拓扑超过一分钟未刷新、空名单或已观测连接容量耗尽的集群。
2. 优先完整且压力低于 90% 的集群，然后是完整但高压的集群，最后才是负载缺失或不完整的集群。同档内依次比较后端同区、同地域、异地，再选压力较低者；同分按设备、目标与集群 ID 稳定打散。
3. 分配有效期 60 秒，客户端约 24–30 秒续租。403 立即停止新分配；网络异常或 503 不延长原租期。切换时重建发现缓存与预占账本，新名单到达前不会回退直连，已有业务连接不迁移。

当前目录静态维护，每个透明代理进程对应一个目标。监控只读，不写 CR 或 Raft。运行 `go test -race ./navigator ./client/gateway ./controlplane/discovery` 验证本地逻辑；实际跨集群路由和网络隔离仍需在部署环境验收。
