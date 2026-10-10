// inspect 只读核对当前 demo 的部署状态，不读取 Secret、不执行 ConfChange。
package main

import (
	"Threshold/operator/internal/kubeaccess"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func run() error {
	path := flag.String("kubeconfig", "", "现有 kubeconfig")
	flag.Parse()
	cfg, e := kubeaccess.Load(*path)
	if e != nil {
		return e
	}
	cfg.Timeout = 8 * time.Second
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	client, e := dynamic.NewForConfig(cfg)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	report := map[string]any{}
	ns := "threshold-system"
	cr, e := client.Resource(schema.GroupVersionResource{Group: "threshold.io", Version: "v1alpha1", Resource: "thresholdclusters"}).Namespace(ns).Get(ctx, "threshold", metav1.GetOptions{})
	if e != nil {
		return e
	}
	replicas, _, _ := unstructured.NestedInt64(cr.Object, "spec", "replicas")
	ids, _, _ := unstructured.NestedStringSlice(cr.Object, "status", "membership", "ids")
	apps, _, _ := unstructured.NestedSlice(cr.Object, "spec", "runtime", "apps")
	report["cr"] = map[string]any{"generation": cr.GetGeneration(), "resourceVersion": cr.GetResourceVersion(), "replicas": replicas, "memberIDs": ids, "managedApps": len(apps)}
	for _, item := range []struct {
		kind, name string
		resource   schema.GroupVersionResource
	}{
		{"statefulset", "threshold", schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}},
		{"operator", "threshold-operator", schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}},
	} {
		obj, e := client.Resource(item.resource).Namespace(ns).Get(ctx, item.name, metav1.GetOptions{})
		if e != nil {
			return e
		}
		count, _, _ := unstructured.NestedInt64(obj.Object, "spec", "replicas")
		ready, _, _ := unstructured.NestedInt64(obj.Object, "status", "readyReplicas")
		containers, _, _ := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", "containers")
		details := []any{}
		for _, c := range containers {
			v, ok := c.(map[string]any)
			if ok {
				details = append(details, map[string]any{"name": v["name"], "image": v["image"], "args": v["args"]})
			}
		}
		report[item.kind] = map[string]any{"replicas": count, "ready": ready, "containers": details}
	}
	pods, e := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns).List(ctx, metav1.ListOptions{})
	if e != nil {
		return e
	}
	summaries := []any{}
	for _, pod := range pods.Items {
		phase, _, _ := unstructured.NestedString(pod.Object, "status", "phase")
		statuses, _, _ := unstructured.NestedSlice(pod.Object, "status", "containerStatuses")
		containers := []any{}
		for _, status := range statuses {
			v, ok := status.(map[string]any)
			if ok {
				waiting, _, _ := unstructured.NestedString(v, "state", "waiting", "reason")
				containers = append(containers, map[string]any{"name": v["name"], "ready": v["ready"], "restarts": v["restartCount"], "imageID": v["imageID"], "waitingReason": waiting})
			}
		}
		summaries = append(summaries, map[string]any{"name": pod.GetName(), "phase": phase, "containers": containers})
	}
	report["pods"] = summaries
	hc, e := rest.HTTPClientFor(cfg)
	if e != nil {
		return e
	}
	defer hc.CloseIdleConnections()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, pod := range pods.Items {
		if !strings.HasPrefix(pod.GetName(), "threshold-operator-") {
			continue
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.Host, "/")+"/api/v1/namespaces/"+ns+"/pods/"+pod.GetName()+"/log?container=operator&tailLines=30", nil)
		if e != nil {
			return e
		}
		resp, e := hc.Do(req)
		if e != nil {
			return e
		}
		body, e := io.ReadAll(io.LimitReader(resp.Body, 32768))
		resp.Body.Close()
		if e == nil && resp.StatusCode == 200 {
			lines := []string{}
			for _, line := range strings.Split(string(body), "\n") {
				if strings.Contains(line, "[operator]") || strings.Contains(line, "- .spec.") {
					lines = append(lines, line)
				}
			}
			report["operatorLog"] = lines
		}
	}
	events, e := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "events"}).Namespace(ns).List(ctx, metav1.ListOptions{FieldSelector: "type=Warning"})
	if e != nil {
		return e
	}
	warnings := []any{}
	for _, event := range events.Items {
		reason, _, _ := unstructured.NestedString(event.Object, "reason")
		message, _, _ := unstructured.NestedString(event.Object, "message")
		name, _, _ := unstructured.NestedString(event.Object, "involvedObject", "name")
		if len(message) > 1200 {
			message = message[:1200]
		}
		warnings = append(warnings, map[string]any{"object": name, "reason": reason, "message": message})
	}
	report["warnings"] = warnings
	svc, e := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "services"}).Namespace(ns).Get(ctx, "threshold-client", metav1.GetOptions{})
	if e != nil {
		return e
	}
	ports, _, _ := unstructured.NestedSlice(svc.Object, "spec", "ports")
	report["businessPorts"] = ports
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	return out.Encode(report)
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "只读部署检查失败:", e)
		os.Exit(1)
	}
}
