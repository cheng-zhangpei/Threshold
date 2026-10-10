package lifecycle

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"time"
)

// 仅读取 CR 指定的 TLS Secret，在内存验证；不创建 CA、不打印 Secret/私钥。
// 共用 Pod 模板会投影全部已计划的节点材料，所以检查全部 slots 而不只新节点。
func (r *Reconciler) certificates(ctx context.Context, cr *unstructured.Unstructured, slots int) error {
	name, _, _ := unstructured.NestedString(cr.Object, "spec", "tlsSecretName")
	secret, e := r.Client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}).Namespace(cr.GetNamespace()).Get(ctx, name, metav1.GetOptions{})
	if e != nil {
		return fmt.Errorf("TLS Secret unavailable: %w", e)
	}
	if secret.GetDeletionTimestamp() != nil {
		return fmt.Errorf("TLS Secret is deleting")
	}
	data, _, e := unstructured.NestedStringMap(secret.Object, "data")
	if e != nil {
		return fmt.Errorf("invalid TLS Secret data")
	}
	read := func(key string) []byte { raw, _ := base64.StdEncoding.DecodeString(data[key]); return raw }
	roots := map[string]*x509.CertPool{}
	for _, key := range []string{"ca.crt", "peer-ca.crt"} {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(read(key)) {
			return fmt.Errorf("invalid TLS trust root %s", key)
		}
		roots[key] = p
	}
	used := map[string]bool{}
	for i := 0; i < slots; i++ {
		pod := fmt.Sprintf("%s-%d", cr.GetName(), i)
		for _, kind := range []string{"server", "peer"} {
			key := pod + "." + kind
			pair, e := tls.X509KeyPair(read(key+".crt"), read(key+".key"))
			if e != nil {
				return fmt.Errorf("missing or invalid node certificate/key: %s", key)
			}
			leaf, e := x509.ParseCertificate(pair.Certificate[0])
			if e != nil {
				return fmt.Errorf("invalid leaf: %s", key)
			}
			identity := string(leaf.RawSubjectPublicKeyInfo)
			if used[identity] {
				return fmt.Errorf("node leaf keys must be independent")
			}
			used[identity] = true
			ca, dns := roots["ca.crt"], fmt.Sprintf("%s-client.%s.svc.cluster.local", cr.GetName(), cr.GetNamespace())
			usages := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			if kind == "peer" {
				ca = roots["peer-ca.crt"]
				dns = pod + "." + cr.GetName() + "-peer"
				usages = append(usages, x509.ExtKeyUsageClientAuth)
			}
			intermediates := x509.NewCertPool()
			for _, der := range pair.Certificate[1:] {
				c, e := x509.ParseCertificate(der)
				if e != nil {
					return fmt.Errorf("invalid chain: %s", key)
				}
				intermediates.AddCert(c)
			}
			for _, usage := range usages {
				if _, e = leaf.Verify(x509.VerifyOptions{Roots: ca, Intermediates: intermediates, DNSName: dns, CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{usage}}); e != nil {
					return fmt.Errorf("node certificate trust/SAN/EKU invalid: %s", key)
				}
			}
		}
	}
	return nil
}
