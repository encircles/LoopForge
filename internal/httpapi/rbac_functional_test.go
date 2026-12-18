package httpapi

import (
	"bytes"
	"net/http"
	"testing"

	"agentflow/internal/domain"
)

// 助手按“是不是项目成员”判断能否进入项目工作台；RBAC 的只读也算。
func TestWorkbenchProjectFollowsRBACRead(t *testing.T) {
	t.Setenv("AGENTFLOW_AUTH_REQUIRED", "true")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	h, _ := workbenchFixture(t)
	if err := h.repo.PutUser(domain.User{LoginName: "rbac-reader"}); err != nil {
		t.Fatal(err)
	}
	reader, _ := h.repo.UserByLoginName("rbac-reader")
	project, _ := h.repo.Project("workbench")
	c, _ := workbenchContext(reader, http.MethodGet, "/", bytes.NewBuffer(nil))
	if h.workbenchProjectAllowed(c, project.ID, reader.ID) {
		t.Fatal("a non-member must be refused while RBAC is off")
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	grantRBAC(t, h.repo, rbacOrg, []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "rbac-reader"}},
		domain.RBACRole{Name: "员工", Permissions: []string{domain.RBACPermProjectRead}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:3"}},
		map[string][]string{project.ID: {"dingtalk:3"}})
	if !h.workbenchProjectAllowed(c, project.ID, reader.ID) {
		t.Fatal("an RBAC reader must reach the workbench of the project")
	}
}

// 定时提示词的保存人必须是项目的可写成员；RBAC 授予的可写也算。
func TestScheduleProjectWriterFollowsRBACWrite(t *testing.T) {
	f := newRBACHTTP(t, "admin", "writer")
	writer, _ := f.s.UserByLoginName("writer")
	admin, _ := f.s.UserByLoginName("admin")
	if err := f.s.PutProject(domain.Project{ID: "sched", Name: "Sched", OwnerID: admin.ID}); err != nil {
		t.Fatal(err)
	}
	project, _ := f.s.Project("sched")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	if scheduleProjectWriter(f.s, project.ID, writer) {
		t.Fatal("a non-member must not be a schedule writer while RBAC is off")
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	grantRBAC(t, f.s, rbacOrg, []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "writer"}},
		domain.RBACRole{Name: "维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeAll, UserIDs: []int64{writer.ID}}, nil)
	if !scheduleProjectWriter(f.s, project.ID, writer) {
		t.Fatal("an RBAC writer must be a schedule writer")
	}
}
