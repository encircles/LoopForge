package botinteraction

import (
	"testing"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/repo"
)

// IM 的通知投递读权限也要尊重 RBAC 授予：部门只读用户虽非显式成员，
// 也应收到所辖部门项目的通知。
func TestProjectVisibleFollowsRBACRead(t *testing.T) {
	t.Setenv("AGENTFLOW_AUTH_REQUIRED", "true")
	t.Setenv("AGENTFLOW_SCHEDULER_ENABLED", "false")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.PutUser(domain.User{LoginName: "im-reader"}); err != nil {
		t.Fatal(err)
	}
	reader, _ := s.UserByLoginName("im-reader")
	if err := s.PutProject(domain.Project{ID: "im-p", Name: "IM", OwnerID: 1}); err != nil {
		t.Fatal(err)
	}
	if ProjectVisible(s, "im-p", reader.ID) {
		t.Fatal("a non-member must not receive notifications while RBAC is off")
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	depts := []domain.RBACDepartment{
		{ID: "dingtalk:1", Source: domain.RBACSourceDingTalk, ExternalID: "1", Name: "示例公司", Path: "示例公司", Active: true},
		{ID: "dingtalk:3", Source: domain.RBACSourceDingTalk, ExternalID: "3", ParentID: "dingtalk:1", Name: "平台组", Path: "示例公司 / 平台组", Depth: 1, Active: true},
	}
	if _, err := s.ApplyOrgSnapshot(domain.RBACOrgSnapshot{Source: domain.RBACSourceDingTalk, Departments: depts, Members: []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "im-reader"}}, FetchedAt: time.Now().UTC()}, domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRole(domain.RBACRole{Name: "员工", Permissions: []string{domain.RBACPermProjectRead}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:3"}}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProjectDepartments("im-p", []string{"dingtalk:3"}, 1); err != nil {
		t.Fatal(err)
	}
	if !ProjectVisible(s, "im-p", reader.ID) {
		t.Fatal("an RBAC reader must receive the project's notifications")
	}
}
