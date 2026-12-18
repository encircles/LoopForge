package httpapi

import (
	"net/http"
	"testing"

	"agentflow/internal/domain"
)

func TestRBACOrgHandlers(t *testing.T) {
	f := newRBACHTTP(t, "admin", "alice")
	grantRBAC(t, f.s, rbacOrg, []domain.RBACMember{
		{DepartmentID: "dingtalk:3", ExternalUserID: "alice"},
		{DepartmentID: "dingtalk:3", ExternalUserID: "u-x", Name: "张三"},
		{DepartmentID: "dingtalk:5", ExternalUserID: "u-y", Name: "李四"},
		{DepartmentID: "dingtalk:5", ExternalUserID: "u-z", Name: "王五"},
	}, domain.RBACRole{}, nil)
	if code := f.call("alice", http.MethodGet, "/api/rbac/org", "").Code; code != http.StatusForbidden {
		t.Fatalf("a non-admin must be refused: %d", code)
	}
	departments, _ := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/org", ""))["departments"].([]any)
	if len(departments) != 3 {
		t.Fatalf("org = %v", departments)
	}
	root, platform := rbacJSONMap(t, departments[0]), rbacJSONMap(t, departments[1])
	if root["id"] != "dingtalk:1" || root["active"] != true || root["memberCount"] != float64(0) || platform["name"] != "平台组" || platform["memberCount"] != float64(1) {
		t.Fatalf("root = %v, platform = %v", root, platform)
	}

	// 未匹配成员：分页，可按姓名和外部标识搜索，带所在部门。
	first := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/org/unmatched?limit=2", ""))
	items, _ := first["items"].([]any)
	if first["total"] != float64(3) || len(items) != 2 {
		t.Fatalf("first page = %v", first)
	}
	second := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/org/unmatched?offset=2&limit=2", ""))
	if items, _ = second["items"].([]any); second["total"] != float64(3) || len(items) != 1 {
		t.Fatalf("second page = %v", second)
	}
	found := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/org/unmatched?query=U-X", ""))
	items, _ = found["items"].([]any)
	if found["total"] != float64(1) || len(items) != 1 {
		t.Fatalf("query by external id ignores case: %v", found)
	}
	item := rbacJSONMap(t, items[0])
	depts, _ := item["departments"].([]any)
	if item["externalUserId"] != "u-x" || item["name"] != "张三" || len(depts) != 1 || rbacJSONMap(t, depts[0])["name"] != "平台组" {
		t.Fatalf("unmatched item = %v", item)
	}

	// 手工绑定：外部人员和平台账号都得存在。
	for _, bad := range []struct {
		body string
		want int
	}{
		{`{"externalUserId":"missing","loginName":"alice"}`, http.StatusNotFound},
		{`{"externalUserId":"u-x","loginName":"nobody"}`, http.StatusNotFound},
	} {
		if code := f.call("admin", http.MethodPost, "/api/rbac/org/identities", bad.body).Code; code != bad.want {
			t.Errorf("%s: want %d, got %d", bad.body, bad.want, code)
		}
	}
	if code := f.call("admin", http.MethodPost, "/api/rbac/org/identities", `{"externalUserId":"u-x","loginName":"alice"}`).Code; code != http.StatusOK {
		t.Fatalf("bind: %d", code)
	}
	if again := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/org/unmatched", "")); again["total"] != float64(2) {
		t.Fatalf("after binding = %v", again)
	}
	if code := f.call("admin", http.MethodDelete, "/api/rbac/org/identities/dingtalk/u-x", "").Code; code != http.StatusOK {
		t.Fatalf("unbind: %d", code)
	}
	if again := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/org/unmatched", "")); again["total"] != float64(3) {
		t.Fatalf("after unbinding = %v", again)
	}
	if code := f.call("admin", http.MethodDelete, "/api/rbac/org/identities/dingtalk/u-x", "").Code; code != http.StatusNotFound {
		t.Fatalf("unbind twice: %d", code)
	}

	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	if code := f.call("admin", http.MethodGet, "/api/rbac/org", "").Code; code != http.StatusNotFound {
		t.Fatalf("org while disabled: %d", code)
	}
}
