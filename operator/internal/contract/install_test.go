package contract

import (
	"os"
	"reflect"
	"testing"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// 本地只检查安装声明的安全约束；不替代真实 API Server 的默认化、准入和拉取验证。
func TestObserveInstallContract(t *testing.T) {
	read := func(name string, target any) {
		t.Helper()
		raw, err := os.ReadFile("../../config/install/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.UnmarshalStrict(raw, target); err != nil {
			t.Fatal(err)
		}
	}
	var ns core.Namespace
	read("namespace.yaml", &ns)
	var dep apps.Deployment
	read("deployment-observe.yaml", &dep)
	if ns.Name != "threshold-system" || dep.Namespace != ns.Name || dep.Name != "threshold-operator" || dep.Spec.Replicas == nil || *dep.Spec.Replicas != 1 || dep.Spec.Strategy.Type != apps.RecreateDeploymentStrategyType {
		t.Fatal("installation identity/single-instance policy")
	}
	if !reflect.DeepEqual(dep.Spec.Selector.MatchLabels, dep.Spec.Template.Labels) {
		t.Fatal("selector mismatch")
	}
	pod := dep.Spec.Template.Spec
	if pod.ServiceAccountName != "threshold-operator" || pod.AutomountServiceAccountToken == nil || !*pod.AutomountServiceAccountToken || len(pod.Containers) != 1 || len(pod.Volumes) != 0 {
		t.Fatal("unexpected credentials/layout")
	}
	sc := pod.SecurityContext
	if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.RunAsUser == nil || *sc.RunAsUser != 10001 || sc.RunAsGroup == nil || *sc.RunAsGroup != 10001 || sc.SeccompProfile == nil || sc.SeccompProfile.Type != core.SeccompProfileTypeRuntimeDefault {
		t.Fatal("non-root runtime policy")
	}
	c := pod.Containers[0]
	if c.Image != "chengzhangpei/threshold-operator@sha256:718475276af498fd5477ec907994d758102be741abc8357895ec739861559fbb" || !reflect.DeepEqual(c.Args, []string{"-in-cluster", "-namespace", "$(POD_NAMESPACE)"}) || len(c.Command) != 0 {
		t.Fatal("unexpected image or writable startup")
	}
	if len(c.Env) != 1 || c.Env[0].Name != "POD_NAMESPACE" || c.Env[0].ValueFrom == nil || c.Env[0].ValueFrom.FieldRef == nil || c.Env[0].ValueFrom.FieldRef.FieldPath != "metadata.namespace" {
		t.Fatal("namespace injection")
	}
	cs := c.SecurityContext
	if cs == nil || cs.AllowPrivilegeEscalation == nil || *cs.AllowPrivilegeEscalation || cs.ReadOnlyRootFilesystem == nil || !*cs.ReadOnlyRootFilesystem || cs.Capabilities == nil || !reflect.DeepEqual(cs.Capabilities.Drop, []core.Capability{"ALL"}) {
		t.Fatal("container privileges")
	}
	if c.ReadinessProbe != nil || c.LivenessProbe != nil || c.StartupProbe != nil || len(c.Ports) != 0 {
		t.Fatal("invented health endpoint")
	}
	if len(c.Resources.Requests) != 2 || len(c.Resources.Limits) != 2 {
		t.Fatal("missing demo resource budget")
	}
}
