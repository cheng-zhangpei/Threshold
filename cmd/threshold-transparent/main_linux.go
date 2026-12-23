// threshold-transparent 负责接收本机 REDIRECT 连接，不需要自己持有修改防火墙的权限。
package main

import (
	"Threshold/client/gateway"
	"Threshold/client/intercept/iptables"
	"Threshold/client/transparent"
	"Threshold/pkg/proto/pb"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"log"
	"net"
	"net/netip"
	"os"
)

func main() {
	scope := flag.String("scope", "", "与规则工具共享的拦截范围 YAML")
	rules := flag.String("rules", "", "仅管理规则：preview/status/apply/remove，不启动代理")
	port := flag.Uint("port", 15001, "本地代理端口，仅监听 127.0.0.1")
	target := flag.String("target", "127.0.0.1:18080", "仅允许此原始 IPv4:端口")
	gatewayAddr := flag.String("gateway", "", "Threshold Listener 的 IPv4:端口")
	discoveryAddr := flag.String("discovery", "", "订阅服务 host:port，与 -gateway 二选一")
	protocol := flag.String("discovery-protocol", "watch", "发现协议：watch 或 delta-ads")
	discoveryName := flag.String("discovery-name", "", "订阅服务证书名称，默认使用订阅地址主机名")
	rate := flag.Int("dial-rate", 50, "本进程每秒发起的网关建连次数，均匀放行")
	queue := flag.Int("dial-queue", 64, "最多同时等待拨号的连接数，含队首")
	name := flag.String("server-name", "", "服务端证书名称，默认验证网关 IP")
	ca := flag.String("ca", "", "网关 CA PEM 文件")
	cert := flag.String("cert", "", "设备证书 PEM 文件，CN 作为 UUID")
	key := flag.String("key", "", "设备私钥 PEM 文件")
	policy := flag.String("gateway-policy", string(gateway.ResourceP2C), "动态选址：resource-p2c、local-p2c、round-robin")
	flag.Parse()
	if *rules != "" && *scope == "" {
		log.Fatal("-rules 必须指定 -scope")
	}
	if *scope != "" {
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "port" || f.Name == "target" {
				log.Fatal("-scope 不能与 -port 或 -target 混用")
			}
		})
		s, err := iptables.Load(*scope)
		if err != nil {
			log.Fatal(err)
		}
		// 管理命令不读取设备私钥。只有明确指定 apply/remove 才会改变规则。
		if *rules == "preview" {
			add, del, _ := s.Preview()
			fmt.Print("# apply (iptables-restore --noflush)\n", add)
			fmt.Print("# remove (iptables-restore --noflush)\n", del)
			return
		}
		if *rules != "" {
			result, err := s.Manage(*rules)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println(result)
			return
		}
		*port = uint(s.ProxyPort)
		*target = fmt.Sprintf("127.0.0.1:%d", s.TargetPort)
	}

	// 先验证地址与身份证书，再接收应用连接。私钥只从文件读取。
	parse := func(s string) netip.AddrPort {
		a, err := netip.ParseAddrPort(s)
		if err != nil || !a.Addr().Is4() || a.Addr().IsUnspecified() || a.Port() == 0 {
			log.Fatalf("无效 IPv4:端口 %q", s)
		}
		return a
	}
	if (*gatewayAddr == "") == (*discoveryAddr == "") {
		log.Fatal("必须指定 -gateway 或 -discovery 之一")
	}
	var endpoint netip.AddrPort
	var manager gateway.Manager
	if *gatewayAddr != "" {
		endpoint = parse(*gatewayAddr)
		manager.Source = gateway.Static(endpoint)
	}
	p := iptables.Proxy{Target: parse(*target), Client: transparent.Client{Gateways: manager}}
	// Proxy 和 Client 都按值传递，必须共享同一个预占账本和拨号时钟。
	admission, err := gateway.NewAdmissionWithPolicy(*rate, *queue, gateway.Policy(*policy))
	if err != nil {
		log.Fatal(err)
	}
	p.Client.Admission = admission
	local := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(*port))
	if *port == 0 || *port > 65535 || p.Target == local || endpoint == local || endpoint == p.Target {
		log.Fatal("请检查监听端口，代理、网关、目标地址不能重合")
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(*ca)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		log.Fatal("无法读取网关 CA")
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		log.Fatal(err)
	}
	p.Client.UUID = leaf.Subject.CommonName
	if len(p.Client.UUID) == 0 || len(p.Client.UUID) > 64 {
		log.Fatal("设备证书 CN 必须为 1 到 64 字节")
	}
	p.Client.TLS = &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: *name, MinVersion: tls.VersionTLS12}
	if *discoveryAddr != "" {
		if *name == "" {
			log.Fatal("动态发现需要 -server-name 验证网关业务证书")
		}
		if _, _, err := net.SplitHostPort(*discoveryAddr); err != nil {
			log.Fatal(err)
		}
		cfg := p.Client.TLS.Clone()
		cfg.ServerName = *discoveryName
		conn, err := grpc.NewClient("dns:///"+*discoveryAddr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			log.Fatal(err)
		}
		defer conn.Close()
		d := gateway.NewDiscovery(admission)
		p.Client.Gateways.Discovery = d
		report := func(err error) { log.Printf("[discovery] %v", err) }
		switch *protocol {
		case "watch":
			go d.Run(context.Background(), pb.NewGatewayDiscoveryClient(conn), report)
		case "delta-ads":
			go d.RunADS(context.Background(), conn, p.Client.UUID, report)
		default:
			log.Fatal("未知发现协议")
		}
	}
	l, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(local))
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("[transparent] listen=%s target=%s gateway=%s discovery=%s", local, p.Target, *gatewayAddr, *discoveryAddr)

	// 每条应用连接对应一条网关连接。达到上限时直接拒绝，不积压等待协程。
	slots := make(chan struct{}, 128)
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			log.Fatal(err)
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				if err := p.Handle(c); err != nil {
					log.Printf("[transparent] session failed: %v", err)
				}
			}()
		default:
			c.SetLinger(0)
			c.Close()
		}
	}
}
