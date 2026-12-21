package lifecycle

import (
	"Threshold/operator/internal/resources"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	"math/big"
	"testing"
	"time"
)

func schemaSecret() schema.GroupVersionResource {
	return schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
}

type fakeControl struct {
	view   View
	events []string
	lose   bool
}

func (f *fakeControl) ConnectMembership(context.Context, *unstructured.Unstructured) (Session, error) {
	return f, nil
}
func (f *fakeControl) View(context.Context) (View, error) { return f.view, nil }
func (f *fakeControl) Close() error                       { return nil }
func (f *fakeControl) Transfer(_ context.Context, leader, target, version uint64) error {
	if f.view.Leader != leader || f.view.ConfVersion != version {
		return fmt.Errorf("stale transfer")
	}
	f.events = append(f.events, fmt.Sprintf("transfer:%d", target))
	f.view.Leader = target
	return nil
}
func (f *fakeControl) Change(_ context.Context, request, action string, id uint64, endpoint string, expected uint64) error {
	if expected != f.view.ConfVersion {
		return Pending{"membership version changed"}
	}
	if request == "" {
		return fmt.Errorf("missing request identity")
	}
	f.events = append(f.events, fmt.Sprintf("%s:%d", action, id))
	switch action {
	case Add:
		f.view.Members = append(f.view.Members, Member{ID: id, Learner: true, Endpoint: endpoint})
	case Promote:
		for i := range f.view.Members {
			if f.view.Members[i].ID == id {
				if f.view.Members[i].Match < f.view.Commit {
					return fmt.Errorf("not caught up")
				}
				f.view.Members[i].Learner = false
			}
		}
	case Remove:
		for i, m := range f.view.Members {
			if m.ID == id {
				f.view.Members = append(f.view.Members[:i], f.view.Members[i+1:]...)
				break
			}
		}
		f.view.Retired = append(f.view.Retired, id)
	}
	f.view.ConfVersion++
	if f.lose {
		f.lose = false
		return fmt.Errorf("response lost after commit")
	}
	return nil
}

type fakeWriter struct {
	client  *fake.FakeDynamicClient
	control *fakeControl
	count   int
	events  []int
}

func (w *fakeWriter) PrepareLayout(_ context.Context, cr *unstructured.Unstructured, count int, ids []uint64) ([]resources.Object, error) {
	return resources.BuildLayout(cr, count, len(ids))
}
func (w *fakeWriter) EnsureLayout(ctx context.Context, cr *unstructured.Unstructured, objects []resources.Object) error {
	var sts *unstructured.Unstructured
	for _, o := range objects {
		if o.Desired.GetKind() == "StatefulSet" {
			sts = o.Desired.DeepCopy()
		}
	}
	n, _, _ := unstructured.NestedInt64(sts.Object, "spec", "replicas")
	count := int(n)
	if count-w.count > 1 || w.count-count > 1 {
		return fmt.Errorf("bulk Pod change")
	}
	if count > w.count { // 新 Pod 不得在 learner 提交之前出现。
		ids, _ := savedIDs(cr)
		member := ids[count-1]
		found := false
		for _, m := range w.control.view.Members {
			if m.ID == member && m.Learner {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("Pod before learner")
		}
	}
	if count < w.count {
		ids, _ := savedIDs(cr)
		for _, m := range w.control.view.Members {
			if m.ID == ids[w.count-1] {
				return fmt.Errorf("Pod deleted before member removal")
			}
		}
	}
	if count != w.count {
		w.events = append(w.events, count)
	}
	w.count = count
	sts.SetUID("sts-uid")
	if _, e := w.client.Resource(stsResource).Namespace("demo").Update(ctx, sts, metav1.UpdateOptions{}); e != nil {
		return e
	}
	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("threshold-%d", i)
		if i >= count {
			_ = w.client.Resource(podResource).Namespace("demo").Delete(ctx, name, metav1.DeleteOptions{})
			continue
		}
		pod := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "namespace": "demo"}, "status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
		pvcName := fmt.Sprintf("data-threshold-%d", i)
		if _, err := w.client.Resource(claimResource).Namespace("demo").Get(ctx, pvcName, metav1.GetOptions{}); err != nil {
			pvc := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": map[string]any{"name": pvcName, "namespace": "demo", "uid": fmt.Sprintf("pvc-%d", i), "labels": map[string]any{"threshold.io/cluster-uid": string(cr.GetUID())}}, "spec": map[string]any{"volumeName": fmt.Sprintf("pv-%d", i)}}}
			if _, err := w.client.Resource(claimResource).Namespace("demo").Create(ctx, pvc, metav1.CreateOptions{}); err != nil {
				return err
			}
		}
		yes := true
		pod.SetOwnerReferences([]metav1.OwnerReference{{UID: "sts-uid", Controller: &yes}})
		if _, e := w.client.Resource(podResource).Namespace("demo").Update(ctx, pod, metav1.UpdateOptions{}); e != nil {
			if _, e = w.client.Resource(podResource).Namespace("demo").Create(ctx, pod, metav1.CreateOptions{}); e != nil {
				return e
			}
		}
	}
	return nil
}
func tlsSecret(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	enc := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	root := enc(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	data := map[string]any{"ca.crt": root, "peer-ca.crt": root}
	for i := 0; i < 5; i++ {
		for j, kind := range []string{"server", "peer"} {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			dns := "threshold-client.demo.svc.cluster.local"
			if kind == "peer" {
				dns = fmt.Sprintf("threshold-%d.threshold-peer", i)
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(10 + i*2 + j)), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{dns}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
			raw, e := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, key)
			if e != nil {
				t.Fatal(e)
			}
			pk, _ := x509.MarshalPKCS8PrivateKey(k)
			prefix := fmt.Sprintf("threshold-%d.%s", i, kind)
			data[prefix+".crt"] = enc(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
			data[prefix+".key"] = enc(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
		}
	}
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "tls", "namespace": "demo"}, "data": data}}
}
func fixture(t *testing.T) (*Reconciler, *fakeControl, *fakeWriter, *unstructured.Unstructured) {
	cr := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "threshold.io/v1alpha1", "kind": "ThresholdCluster", "metadata": map[string]any{"name": "threshold", "namespace": "demo", "uid": "cr-uid", "generation": int64(1)}, "spec": map[string]any{"replicas": int64(3), "image": "test/server", "configMapName": "bootstrap", "tlsSecretName": "tls", "credentialsSecretName": "creds", "storage": map[string]any{"size": "2Gi"}}, "status": map[string]any{"membership": map[string]any{"ids": []any{"1", "2", "3"}}}}}
	children, e := resources.Build(cr)
	if e != nil {
		t.Fatal(e)
	}
	sts := children[2].Desired.DeepCopy()
	sts.SetUID("sts-uid")
	cm := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "threshold-config", "namespace": "demo"}}}
	client := fake.NewSimpleDynamicClient(runtime.NewScheme(), cr, sts, tlsSecret(t), children[0].Desired, children[1].Desired, cm)
	control := &fakeControl{view: voters(1, 2, 3)}
	control.view.Leader = 1
	writer := &fakeWriter{client: client, control: control, count: 3}
	if e = writer.EnsureLayout(context.Background(), cr, children); e != nil {
		t.Fatal(e)
	}
	return &Reconciler{Client: client, Writer: writer, Connector: control}, control, writer, cr
}
func TestReconcileCheckpointAndCommittedResponseLoss(t *testing.T) {
	r, c, w, cr := fixture(t)
	ctx := context.Background()
	c.lose = true
	for _, want := range []int64{5, 3, 5} {
		live, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, cr.GetName(), metav1.GetOptions{})
		unstructured.SetNestedField(live.Object, want, "spec", "replicas")
		live.SetGeneration(live.GetGeneration() + 1)
		r.Client.Resource(crResource).Namespace("demo").Update(ctx, live, metav1.UpdateOptions{})
		converged := false
		for round := 0; round < 40; round++ {
			live, _ = r.Client.Resource(crResource).Namespace("demo").Get(ctx, cr.GetName(), metav1.GetOptions{})
			e := r.Reconcile(ctx, live)
			for i := range c.view.Members {
				c.view.Members[i].Match = c.view.Commit
			}
			if e == nil {
				converged = true
				break
			}
			var p Pending
			if !errors.As(e, &p) && e.Error() != "response lost after commit" {
				t.Fatal(e)
			}
			// 模拟每轮 Operator 重启：不保留进程内迁移阶段，依赖 CR checkpoint 与 Raft 实态。
			r = &Reconciler{Client: r.Client, Writer: w, Connector: c}
		}
		if !converged || w.count != int(want) {
			t.Fatal("did not converge")
		}
	}
	if fmt.Sprint(w.events) != "[4 5 4 3 4 5]" {
		t.Fatal("unexpected Pod steps", w.events)
	}
	if fmt.Sprint(c.events) != "[add-learner:4 promote:4 add-learner:5 promote:5 remove:5 remove:4 add-learner:6 promote:6 add-learner:7 promote:7]" {
		t.Fatal(c.events)
	}
}
func TestMissingCertificateStopsBeforeConfChange(t *testing.T) {
	r, c, w, cr := fixture(t)
	ctx := context.Background()
	unstructured.SetNestedField(cr.Object, int64(5), "spec", "replicas")
	r.Client.Resource(crResource).Namespace("demo").Update(ctx, cr, metav1.UpdateOptions{})
	_ = r.Reconcile(ctx, cr)
	secret, _ := r.Client.Resource(schemaSecret()).Namespace("demo").Get(ctx, "tls", metav1.GetOptions{})
	unstructured.RemoveNestedField(secret.Object, "data", "threshold-3.peer.key")
	r.Client.Resource(schemaSecret()).Namespace("demo").Update(ctx, secret, metav1.UpdateOptions{})
	live, _ := r.Client.Resource(crResource).Namespace("demo").Get(ctx, "threshold", metav1.GetOptions{})
	if e := r.Reconcile(ctx, live); e == nil {
		t.Fatal("missing cert accepted")
	}
	if len(c.events) != 0 || w.count != 3 {
		t.Fatal("changed cluster before dependencies ready")
	}
}
