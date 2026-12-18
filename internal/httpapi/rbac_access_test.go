package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/engine"
	"agentflow/internal/repo"
	"agentflow/internal/runtime"

	"github.com/gin-gonic/gin"
)

// newRBACHTTP 起一套开启了登录和 RBAC 的服务，并注册几个账号；第一个是平台管理员。
func newRBACHTTP(t *testing.T, logins ...string) *rbacHTTP {
	t.Helper()
	t.Setenv("AGENTFLOW_AUTH_REQUIRED", "true")
	t.Setenv("AGENTFLOW_SCHEDULER_ENABLED", "false")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	h := New(s, engine.New(s, runtime.NewManager(t.TempDir())), nil, "", "")
	f := &rbacHTTP{t: t, h: h, s: s, cookies: map[string]*http.Cookie{}}
	for _, login := range logins {
		r := httptest.NewRequest(http.MethodPost, "http://localhost/api/auth/register", bytes.NewBufferString(`{"login":"`+login+`","password":"secret1"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://localhost")
		r.RemoteAddr = "192.0.2.10:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
			t.Fatalf("register %s: %d %s", login, w.Code, w.Body.String())
		}
		f.cookies[login] = w.Result().Cookies()[0]
	}
	return f
}

type rbacHTTP struct {
	t       *testing.T
	h       *gin.Engine
	s       *repo.Store
	cookies map[string]*http.Cookie
}

func (f *rbacHTTP) call(login, method, path, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, "http://localhost"+path, bytes.NewBufferString(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost")
	r.AddCookie(f.cookies[login])
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

// projectIDs 解出项目列表响应里的 id；restricted 为真的项目后面跟一个感叹号。
func (f *rbacHTTP) projectIDs(rec *httptest.ResponseRecorder) []string {
	f.t.Helper()
	var items []struct {
		ID         string `json:"id"`
		Restricted bool   `json:"restricted"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		f.t.Fatalf("decode projects: %v %s", err, rec.Body.String())
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item.Restricted {
			out = append(out, item.ID+"!")
		} else {
			out = append(out, item.ID)
		}
	}
	sort.Strings(out)
	return out
}

func grantRBAC(t *testing.T, s *repo.Store, departments []domain.RBACDepartment, members []domain.RBACMember, role domain.RBACRole, bindings map[string][]string) {
	t.Helper()
	if _, err := s.ApplyOrgSnapshot(domain.RBACOrgSnapshot{Source: domain.RBACSourceDingTalk, Departments: departments, Members: members, FetchedAt: time.Now().UTC()}, domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if role.Name != "" {
		if _, err := s.SaveRole(role, 1); err != nil {
			t.Fatal(err)
		}
	}
	for project, depts := range bindings {
		if err := s.SetProjectDepartments(project, depts, 1); err != nil {
			t.Fatal(err)
		}
	}
}

// rbacOrg 是所有 httpapi 测试共用的组织：示例公司(1) → 平台组(3)、财务部(5)。
var rbacOrg = []domain.RBACDepartment{
	{ID: "dingtalk:1", Source: domain.RBACSourceDingTalk, ExternalID: "1", Name: "示例公司", Path: "示例公司", Active: true},
	{ID: "dingtalk:3", Source: domain.RBACSourceDingTalk, ExternalID: "3", ParentID: "dingtalk:1", Name: "平台组", Path: "示例公司 / 平台组", Depth: 1, Active: true},
	{ID: "dingtalk:5", Source: domain.RBACSourceDingTalk, ExternalID: "5", ParentID: "dingtalk:1", Name: "财务部", Path: "示例公司 / 财务部", Depth: 1, Active: true},
}

func TestRBACProjectReadAndWriteThroughHTTP(t *testing.T) {
	f := newRBACHTTP(t, "admin", "owner", "alice", "carol")
	owner, _ := f.s.UserByLoginName("owner")
	for _, id := range []string{"p1", "p2"} {
		if err := f.s.PutProject(domain.Project{ID: id, Name: id, OwnerID: owner.ID}); err != nil {
			t.Fatal(err)
		}
	}
	people := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "alice"}, {DepartmentID: "dingtalk:5", ExternalUserID: "carol"}}
	grantRBAC(t, f.s, rbacOrg, people,
		domain.RBACRole{Name: "平台维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:3"}},
		map[string][]string{"p1": {"dingtalk:3"}})

	if got := f.projectIDs(f.call("alice", http.MethodGet, "/api/projects", "")); !rbacEqualStrings(got, []string{"p1"}) {
		t.Fatalf("alice project list = %v", got)
	}
	// 测试库自带项目 platform（有 Owner），对 alice 是受限条目。
	if got := f.projectIDs(f.call("alice", http.MethodGet, "/api/projects?scope=all", "")); !rbacEqualStrings(got, []string{"p1", "p2!", "platform!"}) {
		t.Fatalf("alice directory = %v", got)
	}
	if got := f.projectIDs(f.call("carol", http.MethodGet, "/api/projects", "")); len(got) != 0 {
		t.Fatalf("carol has no role: %v", got)
	}
	if code := f.call("alice", http.MethodGet, "/api/projects/p1", "").Code; code != http.StatusOK {
		t.Fatalf("alice GET p1 = %d", code)
	}
	if code := f.call("alice", http.MethodGet, "/api/projects/p2", "").Code; code != http.StatusForbidden {
		t.Fatalf("alice GET p2 = %d", code)
	}
	if code := f.call("alice", http.MethodPost, "/api/issues", `{"id":"i-rbac","projectId":"p1","title":"RBAC"}`).Code; code == http.StatusForbidden {
		t.Fatalf("alice must write in p1 through RBAC: %d", code)
	}
	if code := f.call("alice", http.MethodPost, "/api/issues", `{"id":"i-rbac-2","projectId":"p2","title":"RBAC"}`).Code; code != http.StatusForbidden {
		t.Fatalf("alice must not write in p2: %d", code)
	}

	// 只读角色：能看，不能写。
	grantRBAC(t, f.s, rbacOrg, people,
		domain.RBACRole{Name: "员工", Permissions: []string{domain.RBACPermProjectRead}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}},
		map[string][]string{"p1": {"dingtalk:3", "dingtalk:5"}})
	if code := f.call("carol", http.MethodGet, "/api/projects/p1", "").Code; code != http.StatusOK {
		t.Fatalf("carol GET p1 = %d", code)
	}
	if code := f.call("carol", http.MethodPost, "/api/issues", `{"id":"i-rbac-3","projectId":"p1","title":"RBAC"}`).Code; code != http.StatusForbidden {
		t.Fatalf("a read-only role must not write: %d", code)
	}

	// 开关关掉：回到旧规则。
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	if got := f.projectIDs(f.call("alice", http.MethodGet, "/api/projects", "")); len(got) != 0 {
		t.Fatalf("RBAC off: alice project list = %v", got)
	}
	if code := f.call("alice", http.MethodGet, "/api/projects/p1", "").Code; code != http.StatusForbidden {
		t.Fatalf("RBAC off: alice GET p1 = %d", code)
	}
}

func rbacEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
