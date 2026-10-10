package resources

import (
	"bytes"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/structured-merge-diff/v6/fieldpath"
	"strings"
)

// legacySelfConflict 不把所有 Conflict 当成可重试：RV 冲突、其他管理者的
// 字段冲突，以及缺少 managedFields 证据的错误，一律不能触发 Force。
// 首版通过 Create(FieldManager) 创建资源会留下 Update 所有权；API Server
// 区分 Update/Apply，即使名称相同也会阻挡镜像/副本变更。这里只迁移自身
// 历史字段。原请求携带的 UID/RV 不变，迁移期间的并发写入仍会使请求失败。
func legacySelfConflict(current *unstructured.Unstructured, err error) bool {
	if !apierrors.IsConflict(err) || current.GetUID() == "" || current.GetResourceVersion() == "" {
		return false
	}
	status, ok := err.(apierrors.APIStatus)
	if !ok {
		return false
	}
	details := status.Status().Details
	if details == nil || len(details.Causes) == 0 {
		return false
	}
	own := map[string]bool{}
	other := map[string]bool{}
	for _, entry := range current.GetManagedFields() {
		if entry.FieldsType != "FieldsV1" || entry.FieldsV1 == nil {
			continue
		}
		set := &fieldpath.Set{}
		if e := set.FromJSON(bytes.NewReader(entry.FieldsV1.Raw)); e != nil {
			return false
		}
		target := other
		if entry.Manager == fieldManager && entry.Operation == metav1.ManagedFieldsOperationUpdate && entry.Subresource == "" && entry.APIVersion == current.GetAPIVersion() {
			target = own
		}
		set.Iterate(func(p fieldpath.Path) { target[p.String()] = true })
	}
	for _, cause := range details.Causes {
		// 报错明确指向本管理者，不能仅凭 FieldsV1 中存在同名字段推定归属。
		prefix := "conflict with \"" + fieldManager + "\""
		if cause.Type != metav1.CauseTypeFieldManagerConflict || !strings.HasPrefix(cause.Message, prefix) || !own[cause.Field] {
			return false
		}
		// 自身 Apply 可能与 Update 共享未修改字段，允许这个情形；外部同字段
		// 所有者不允许。下面单独核验其他管理者，避免误将自身 Apply 当成外部。
		if other[cause.Field] {
			for _, entry := range current.GetManagedFields() {
				if entry.Manager == fieldManager || entry.FieldsV1 == nil {
					continue
				}
				set := &fieldpath.Set{}
				if e := set.FromJSON(bytes.NewReader(entry.FieldsV1.Raw)); e != nil {
					return false
				}
				found := false
				set.Iterate(func(p fieldpath.Path) {
					if p.String() == cause.Field {
						found = true
					}
				})
				if found {
					return false
				}
			}
		}
	}
	return true
}
