# Linux 透明代理实验

普通 TCP 应用连接原目标。内核 REDIRECT 把连接交给本机代理，代理用
SO_ORIGINAL_DST 取回原目标，并通过 mTLS 和 v3 握手把它告诉 Threshold。
网关从自己的网络空间拨号，因此 127.0.0.1 指网关所在的机器。

在仓库根目录编译并启动（替换示例地址和证书路径）：

```sh
go build -o ./threshold-transparent ./cmd/threshold-transparent
scope=client/intercept/iptables/scope.example.yaml
./threshold-transparent -scope "$scope" -rules preview
./threshold-transparent -scope "$scope" \
  -gateway 127.0.0.1:8443 -server-name gateway.example.test \
  -ca ca.crt -cert device.crt -key device.key
```

本地代理的所有目标共用拨号节奏：默认 `-dial-rate 50 -dial-queue 64`，每隔至少
20ms 放行一次，最多 64 条等待（含队首）。等待占用原有 128 个本地处理槽，
与 DNS、TLS、v3 协商共用 10 秒预算。队满、超时或选中成员已撤回时终止该次
连接，不绕过网关。已建立连接的请求数和传输速率不受这两个参数限制。

动态发现模式通过 `-gateway-policy` 选择策略：

- `resource-p2c`（默认）：过滤估计已满的节点，随机二选一比较连接压力和流量压力的较大值。样本不足时回退到本地比较。
- `local-p2c`：随机二选一，仅比较本机建连中与已建立连接总数。
- `round-robin`：按订阅列表等权轮询，不读取负载。

三者共享拨号限速和预占记账。预占在 DNS 前登记，握手成功转为已建立，
失败或断开即释放。静态入口同样限速，但没有多节点选择。
全局观测需单独开启，见[采集与评分说明](../../../controlplane/README.md)。

网关须启用客户端证书校验，证书 CN 是设备 UUID。先确认代理监听，再由管理员
在同一实验网络命名空间内另开终端执行以下命令。配置只匹配测试应用
的 UID，代理和同机网关使用其他 UID，避免网关拨回原目标时再次被重定向。
代理本身不修改规则，也不区分同一规则下不同应用的身份。

```sh
scope=client/intercept/iptables/scope.example.yaml
sudo ./threshold-transparent -scope "$scope" -rules apply
sudo ./threshold-transparent -scope "$scope" -rules status
# 测试结束，先撤销规则再停代理
sudo ./threshold-transparent -scope "$scope" -rules remove
```

每个网络命名空间只管理一个范围。nat 表的 OUTPUT 通过带 threshold-entry-v1
标记的 TCP 入口跳到 THRESHOLD_OUT。链中只有一条带 threshold-local-v1 的规则，
匹配指定 UID、回环目标和端口后才 REDIRECT；未命中则回到 OUTPUT 继续处理。
apply/remove 使用 iptables-restore --noflush 一次提交，不清空已有 NAT 规则。
preview 分别显示安装与撤销两个事务，不能把整个输出当作安装脚本。

status 返回 legacy 表示检测到旧版带标记的 OUTPUT 直挂规则。保留原 YAML，
变更时先用旧配置 remove，再切换代理和规则；期间应暂停应用，避免新连接直连。
旧的无标记教学规则不会自动接管，请先核对。status 只检查规则是否存在，
不保证代理就绪、前置规则没有截走流量或网关可用。代理退出后规则仍保留。
此工具不负责跨重启持久化或定期修复漂移。

本地 connect 成功只代表连上代理。网关拒绝时，应用可能在后续读写才看到重置。
每进程最多 128 条会话；建连预算 10 秒，半关闭后另一方向最多保留 30 秒。
只支持 IPv4 TCP、mTLS、Stream V1，不检查 HTTP 内容。

## 复现实验

在有 iptables、setpriv 的 Linux 上以普通用户运行。测试只在临时网络命名空间内
添加规则，测试进程降回普通用户；源端口限制让同进程内的网关拨号不会再次命中。

```sh
lab=$(mktemp -d)
go test -c -o "$lab/listener.test" ./server/tcp_listener
sudo unshare --net sh -ec '
  ip link set lo up
  iptables -t nat -N THRESHOLD_OUT
  iptables -t nat -A THRESHOLD_OUT -p tcp -d 127.0.0.1/32 --dport 18080 -m owner --uid-owner "$1" -j REDIRECT --to-ports 15001
  iptables -t nat -A OUTPUT -p tcp --sport 19001:19002 -j THRESHOLD_OUT
  THRESHOLD_PROXY_LAB=1 setpriv --reuid="$1" --regid="$2" --clear-groups "$3" -test.run TestTransparentRedirect -test.v -test.timeout 20s
' sh "$(id -u)" "$(id -g)" "$lab/listener.test"
```
