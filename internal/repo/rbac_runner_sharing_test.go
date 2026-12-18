package repo

import (
	"errors"
	"testing"

	"agentflow/internal/domain"
)

// RBAC 授予的可写成员不是项目成员，但机器共享要认他：否则他既分享不了
// 机器，也用不了别人分享给项目的机器。
func TestRBACWriterCanUseSharedRunner(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	owner := rbacPutUser(t, s, "owner", 0)         // 项目 Owner
	runnerOwner := rbacPutUser(t, s, "machine", 0) // 机器绑定人，不是项目成员
	member := rbacPutUser(t, s, "member", 0)
	project := domain.Project{ID: "p1", Name: "P1", OwnerID: owner.ID, Members: []domain.ProjectMember{{UserID: member.ID, Role: domain.ProjectRoleMember}}}
	if err := s.PutProject(project); err != nil {
		t.Fatal(err)
	}
	runner := domain.Runner{ID: "r1", Name: "R1", OwnerUserID: runnerOwner.ID, RunnerVersion: "99.0.0", Status: domain.RunnerStatusOnline, OS: "linux"}
	if err := s.PutRunner(runner); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRunnerSharedProjects("r1", runnerOwner.ID, []string{"p1"}); !errors.Is(err, ErrRunnerProjectDenied) {
		t.Fatalf("without RBAC a non-member cannot share a runner into the project: %v", err)
	}

	rbacEnable(t)
	if _, err := s.SaveRole(domain.RBACRole{Name: "外部维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeAll, UserIDs: []int64{runnerOwner.ID}}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRunnerSharedProjects("r1", runnerOwner.ID, []string{"p1"}); err != nil {
		t.Fatalf("an RBAC writer must be able to share a runner into the project: %v", err)
	}
	runner, _ = s.Runner("r1")
	if !s.CanUseRunner(runner, "p1", member.ID) {
		t.Fatal("the project member must be able to use the runner shared by an RBAC writer")
	}
	views := s.RunnersForUser(runnerOwner.ID, "p1")
	if len(views) != 1 || !views[0].CanUseInProject {
		t.Fatalf("an RBAC writer must see the runner as usable in the project: %+v", views)
	}
}

// 只读角色不算可写：分享机器仍然被拒。
func TestRBACReaderCannotShareRunner(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	owner := rbacPutUser(t, s, "owner", 0)
	reader := rbacPutUser(t, s, "reader", 0)
	if err := s.PutProject(domain.Project{ID: "p1", Name: "P1", OwnerID: owner.ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRunner(domain.Runner{ID: "r1", Name: "R1", OwnerUserID: reader.ID, RunnerVersion: "99.0.0", Status: domain.RunnerStatusOnline, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRole(domain.RBACRole{Name: "访客", Permissions: []string{domain.RBACPermProjectRead}, DataScope: domain.RBACScopeAll, UserIDs: []int64{reader.ID}}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRunnerSharedProjects("r1", reader.ID, []string{"p1"}); !errors.Is(err, ErrRunnerProjectDenied) {
		t.Fatalf("a read-only role must not share a runner into the project: %v", err)
	}
}
