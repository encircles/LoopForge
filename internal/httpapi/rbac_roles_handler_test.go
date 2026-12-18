package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"agentflow/internal/domain"
)

func rbacFindProject(t *testing.T, f *rbacHTTP, id string) map[string]any {
	t.Helper()
	for _, item := range rbacJSONArray(t, f.call("admin", http.MethodGet, "/api/rbac/projects", "")) {
		if view := rbacJSONMap(t, item); view["id"] == id {
			return view
		}
	}
	t.Fatalf("project %s is not listed", id)
	return nil
}

func TestRBACRoleAndProjectHandlers(t *testing.T) {
	f := newRBACHTTP(t, "admin", "alice", "bob")
	grantRBAC(t, f.s, rbacOrg, nil, domain.RBACRole{}, nil)
	if code := f.call("alice", http.MethodGet, "/api/rbac/roles", "").Code; code != http.StatusForbidden {
		t.Fatalf("a non-admin must be refused: %d", code)
	}
	if w := f.call("admin", http.MethodGet, "/api/rbac/roles", ""); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("empty roles: %d %s", w.Code, w.Body.String())
	}
	created := rbacJSON(t, f.call("admin", http.MethodPost, "/api/rbac/roles", `{"name":"员工","permissions":["project.read"],"dataScope":"dept","departmentIds":["dingtalk:1"],"userLogins":["alice","bob"]}`))
	id, _ := created["id"].(string)
	users, _ := created["users"].([]any)
	roleDepartments, _ := created["departments"].([]any)
	if id == "" || len(users) != 2 || created["dataScope"] != "dept" || created["name"] != "员工" || len(roleDepartments) != 1 || rbacJSONMap(t, roleDepartments[0])["name"] != "示例公司" {
		t.Fatalf("created role = %v", created)
	}
	for _, bad := range []struct {
		body string
		want int
	}{
		{`{"name":"员工","permissions":["project.read"],"userLogins":["alice"]}`, http.StatusConflict},
		{`{"name":"坏","permissions":["project.delete"],"userLogins":["alice"]}`, http.StatusBadRequest},
		{`{"name":"坏","permissions":["project.read"],"userLogins":["nobody"]}`, http.StatusBadRequest},
		{`{"name":"坏","permissions":["project.read"],"departmentIds":["dingtalk:404"]}`, http.StatusBadRequest},
		{`{"name":"坏","permissions":["project.read"]}`, http.StatusBadRequest},
	} {
		if code := f.call("admin", http.MethodPost, "/api/rbac/roles", bad.body).Code; code != bad.want {
			t.Errorf("%s: want %d, got %d", bad.body, bad.want, code)
		}
	}
	updated := rbacJSON(t, f.call("admin", http.MethodPut, "/api/rbac/roles/"+id, `{"name":"员工","description":"全公司","permissions":["project.read","project.write"],"dataScope":"dept_and_children","departmentIds":["dingtalk:1"]}`))
	if updated["id"] != id || updated["description"] != "全公司" || len(updated["users"].([]any)) != 0 {
		t.Fatalf("updated role = %v", updated)
	}
	if code := f.call("admin", http.MethodPut, "/api/rbac/roles/missing", `{"name":"别的","permissions":["project.read"],"userLogins":["alice"]}`).Code; code != http.StatusNotFound {
		t.Fatalf("update an unknown role: %d", code)
	}

	admin, _ := f.s.UserByLoginName("admin")
	for _, project := range []domain.Project{{ID: "p1", Name: "核心服务", OwnerID: admin.ID}, {ID: "open", Name: "共享"}} {
		if err := f.s.PutProject(project); err != nil {
			t.Fatal(err)
		}
	}
	if open := rbacFindProject(t, f, "open"); open["open"] != true || open["memberCount"] != float64(0) {
		t.Fatalf("an open project must be flagged: %v", open)
	}
	if owned := rbacFindProject(t, f, "p1"); owned["open"] != false || owned["memberCount"] != float64(1) {
		t.Fatalf("a project with an owner counts the owner: %v", owned)
	}
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/api/rbac/projects/p1/departments", `{"departmentIds":["dingtalk:3"]}`, http.StatusOK},
		{"/api/rbac/projects/p1/departments", `{"departmentIds":["dingtalk:404"]}`, http.StatusBadRequest},
		{"/api/rbac/projects/missing/departments", `{"departmentIds":[]}`, http.StatusNotFound},
	} {
		if code := f.call("admin", http.MethodPut, tc.path, tc.body).Code; code != tc.want {
			t.Errorf("%s %s: want %d, got %d", tc.path, tc.body, tc.want, code)
		}
	}
	if depts := rbacFindProject(t, f, "p1")["departments"].([]any); len(depts) != 1 || rbacJSONMap(t, depts[0])["name"] != "平台组" {
		t.Fatalf("p1 departments = %v", depts)
	}
	if code := f.call("alice", http.MethodPut, "/api/rbac/projects/p1/departments", `{"departmentIds":[]}`).Code; code != http.StatusForbidden {
		t.Fatalf("a non-admin must not attach projects: %d", code)
	}
	if code := f.call("admin", http.MethodDelete, "/api/rbac/roles/"+id, "").Code; code != http.StatusOK {
		t.Fatalf("delete role: %d", code)
	}
	if w := f.call("admin", http.MethodGet, "/api/rbac/roles", ""); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("roles after delete: %s", w.Body.String())
	}
	if code := f.call("admin", http.MethodDelete, "/api/rbac/roles/"+id, "").Code; code != http.StatusNotFound {
		t.Fatalf("delete twice: %d", code)
	}
}
