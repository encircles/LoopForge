package engine

import (
	"context"
	"strings"
	"testing"

	"agentflow/internal/domain"
	"agentflow/internal/repo"
	"agentflow/internal/runtime"
)

// 自动分配机器要求责任人是项目的可写成员；RBAC 授予的可写也算。
func TestAutoAssignCandidatesFollowRBACProjectWrite(t *testing.T) {
	f := newAutoAssignFixture(t)
	f.machine("rbac-pool", 0, true)
	// 夹具给项目预设的成员 ID 是 2；先注册一个占位账号，免得新账号恰好撞上。
	for _, login := range []string{"padding", "rbac-writer"} {
		if err := f.s.PutUser(domain.User{LoginName: login}); err != nil {
			t.Fatal(err)
		}
	}
	outsider, _ := f.s.UserByLoginName("rbac-writer")
	project, _ := f.s.Project(f.ec.ProjectID)
	if project.HasWritableMember(outsider.ID) {
		t.Fatal("the test needs an account that is not a member of the fixture project")
	}
	ec := f.ec
	ec.ResponsibleUserID = outsider.ID
	if got := f.e.autoAssignCandidates(ec, false); len(got) != 0 {
		t.Fatalf("without RBAC a non-member gets no runner candidates: %+v", got)
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	if _, err := f.s.SaveRole(domain.RBACRole{Name: "外部维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeAll, UserIDs: []int64{outsider.ID}}, 0); err != nil {
		t.Fatal(err)
	}
	if got := f.e.autoAssignCandidates(ec, false); len(got) == 0 {
		t.Fatal("an RBAC writer must get runner candidates")
	}
}

// 运行使用项目凭据时校验责任人是不是项目的可写成员；RBAC 授予的可写也算。
func TestRunProjectCredentialsFollowRBACWrite(t *testing.T) {
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	e := New(s, runtime.NewManager(t.TempDir()))
	if err := s.PutUser(domain.User{LoginName: "rbac-writer"}); err != nil {
		t.Fatal(err)
	}
	writer, _ := s.UserByLoginName("rbac-writer")
	owner, _ := s.UserByLoginName("demo-owner")
	if err := s.PutProject(domain.Project{ID: "p-cred", Name: "P", OwnerID: owner.ID}); err != nil {
		t.Fatal(err)
	}
	run := domain.Run{ID: "r-cred", ExecutionContext: domain.TelemetryContext{ProjectID: "p-cred", ResponsibleUserID: writer.ID}, WorkflowSnapshot: domain.WorkflowDefinition{ID: "wf", ProjectID: "p-cred", ProjectCredentialIDs: []string{"c1"}}}
	_, err = e.ResolveRunProjectCredentialEnv(context.Background(), run)
	if err == nil || !strings.Contains(err.Error(), "无权使用项目凭据") {
		t.Fatalf("without RBAC a non-member cannot use project credentials: %v", err)
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	if _, err := s.SaveRole(domain.RBACRole{Name: "外部维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeAll, UserIDs: []int64{writer.ID}}, 0); err != nil {
		t.Fatal(err)
	}
	_, err = e.ResolveRunProjectCredentialEnv(context.Background(), run)
	if err != nil && strings.Contains(err.Error(), "无权使用项目凭据") {
		t.Fatalf("an RBAC writer must not be refused by the membership rule: %v", err)
	}
}
