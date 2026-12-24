package main

import (
	"Threshold/dashboard"
	"Threshold/navigator"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"gopkg.in/yaml.v3"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"
)

func roots(path string) *x509.CertPool {
	data, err := os.ReadFile(path)
	p := x509.NewCertPool()
	if err != nil || !p.AppendCertsFromPEM(data) {
		log.Fatal("invalid CA file: ", path)
	}
	return p
}
func pair(cert, key string) tls.Certificate {
	p, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		log.Fatal(err)
	}
	return p
}
func main() {
	addr := flag.String("listen", "127.0.0.1:9445", "Navigator HTTPS 监听地址")
	file := flag.String("config", "", "集群目录与授权 YAML")
	cert := flag.String("cert", "", "服务端证书")
	key := flag.String("key", "", "服务端私钥")
	clients := flag.String("client-ca", "", "设备和监控管理员的信任根")
	ca := flag.String("watch-ca", "", "控制面信任根")
	wc := flag.String("watch-cert", "", "只读订阅证书")
	wk := flag.String("watch-key", "", "只读订阅私钥")
	flag.Parse()
	f, err := os.Open(*file)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var config navigator.Config
	if err = dec.Decode(&config); err != nil {
		log.Fatal(err)
	}
	if dec.Decode(new(any)) != io.EOF {
		log.Fatal("expected one YAML document")
	}
	catalog, err := navigator.New(config)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if err = catalog.Start(ctx, &tls.Config{RootCAs: roots(*ca), Certificates: []tls.Certificate{pair(*wc, *wk)}, MinVersion: tls.VersionTLS12}); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: catalog.Handler(dashboard.Monitor), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute, TLSConfig: &tls.Config{ClientCAs: roots(*clients), ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{pair(*cert, *key)}, MinVersion: tls.VersionTLS12}}
	go func() { <-ctx.Done(); srv.Close() }()
	log.Printf("Navigator: https://%s (%d clusters)", *addr, len(config.Clusters))
	if err = srv.ListenAndServeTLS("", ""); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
