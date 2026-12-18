package repo

import (
	"errors"
	"testing"
	"time"

	"agentflow/internal/domain"
)

func rbacSeedOrg(t *testing.T, s *Store) {
	t.Helper()
	rbacEnable(t)
	depts := append([]domain.RBACDepartment{}, rbacOrgDepartments...)
	depts = append(depts, domain.RBACDepartment{ID: "dingtalk:9", Source: domain.RBACSourceDingTalk, ExternalID: "9", ParentID: "dingtalk:1", Name: "旧部门", Depth: 1, Active: true})
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(depts), domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// 第二次同步少了「旧部门」，它被停用。
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments), domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func TestRBACSaveRole(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacSeedOrg(t, s)
	read := []string{domain.RBACPermProjectRead}
	for _, tc := range []struct {
		role domain.RBACRole
		want error
	}{
		{domain.RBACRole{Name: "空", DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}}, domain.ErrRBACRoleNoPermission},
		{domain.RBACRole{Name: "停用", Permissions: read, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:9"}}, ErrRBACDepartmentInactive},
		{domain.RBACRole{Name: "不存在", Permissions: read, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:404"}}, ErrRBACDepartmentInactive},
	} {
		if _, err := s.SaveRole(tc.role, 1); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", tc.role.Name, tc.want, err)
		}
	}
	role, err := s.SaveRole(domain.RBACRole{Name: "员工", Permissions: read, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if role.ID == "" || role.CreatedBy != 1 || role.CreatedAt.IsZero() {
		t.Fatalf("a new role needs an id, an author and a timestamp: %+v", role)
	}
	if _, err := s.SaveRole(domain.RBACRole{Name: "员工", Permissions: read, DataScope: domain.RBACScopeAll, UserIDs: []int64{1}}, 1); !errors.Is(err, ErrRBACRoleNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	updated, err := s.SaveRole(domain.RBACRole{ID: role.ID, Name: "员工", Description: "全公司", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeDeptAndChildren, DepartmentIDs: []string{"dingtalk:1"}, UserIDs: []int64{2}}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != role.ID || updated.CreatedBy != 1 || updated.Description != "全公司" || len(updated.Permissions) != 1 || updated.Permissions[0] != domain.RBACPermProjectWrite {
		t.Fatalf("update changed the wrong fields: %+v", updated)
	}
	if _, err := s.SaveRole(domain.RBACRole{ID: "missing", Name: "别的", Permissions: read, DataScope: domain.RBACScopeAll, UserIDs: []int64{1}}, 1); !errors.Is(err, ErrRBACRoleNotFound) {
		t.Fatalf("updating an unknown role: %v", err)
	}
	roles, err := s.Roles()
	if err != nil || len(roles) != 1 || roles[0].DataScope != domain.RBACScopeDeptAndChildren || len(roles[0].UserIDs) != 1 || roles[0].UserIDs[0] != 2 {
		t.Fatalf("Roles() = %+v %v", roles, err)
	}
	if err := s.DeleteRole(role.ID); err != nil {
		t.Fatal(err)
	}
	if roles, _ = s.Roles(); len(roles) != 0 {
		t.Fatalf("role was not deleted: %+v", roles)
	}
	if err := s.DeleteRole(role.ID); !errors.Is(err, ErrRBACRoleNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}
}

// 角色名忽略大小写查重：新建和改名都查。
func TestRBACRoleNameIsUniqueIgnoringCase(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacSeedOrg(t, s)
	read := []string{domain.RBACPermProjectRead}
	ops := domain.RBACRole{Name: "Ops", Permissions: read, DataScope: domain.RBACScopeAll, UserIDs: []int64{1}}
	if _, err := s.SaveRole(ops, 1); err != nil {
		t.Fatal(err)
	}
	ops.Name = "ops"
	if _, err := s.SaveRole(ops, 1); !errors.Is(err, ErrRBACRoleNameTaken) {
		t.Fatalf("a name that differs only by case is taken: %v", err)
	}
	dev, err := s.SaveRole(domain.RBACRole{Name: "Dev", Permissions: read, DataScope: domain.RBACScopeAll, UserIDs: []int64{1}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRole(domain.RBACRole{ID: dev.ID, Name: "OPS", Permissions: read, DataScope: domain.RBACScopeAll, UserIDs: []int64{1}}, 1); !errors.Is(err, ErrRBACRoleNameTaken) {
		t.Fatalf("renaming a role to another role's name is refused: %v", err)
	}
	// 改回自己的名字不算重名。
	if _, err := s.SaveRole(domain.RBACRole{ID: dev.ID, Name: "dev", Permissions: read, DataScope: domain.RBACScopeAll, UserIDs: []int64{1}}, 1); err != nil {
		t.Fatalf("a role may keep its own name: %v", err)
	}
}

func TestRBACSetProjectDepartments(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacSeedOrg(t, s)
	if err := s.SetProjectDepartments("p1", []string{"dingtalk:3", "dingtalk:3", " dingtalk:1 "}, 1); err != nil {
		t.Fatal(err)
	}
	got := s.ProjectDepartments("p1")
	if len(got) != 2 || got[0] != "dingtalk:1" || got[1] != "dingtalk:3" {
		t.Fatalf("ProjectDepartments(p1) = %v", got)
	}
	if err := s.SetProjectDepartments("p1", []string{"dingtalk:9"}, 1); !errors.Is(err, ErrRBACDepartmentInactive) {
		t.Fatalf("an inactive department must be rejected: %v", err)
	}
	if got := s.ProjectDepartments("p1"); len(got) != 2 {
		t.Fatalf("a rejected update must keep the bindings: %v", got)
	}
	if err := s.SetProjectDepartments("p1", nil, 1); err != nil {
		t.Fatal(err)
	}
	if got := s.ProjectDepartments("p1"); len(got) != 0 {
		t.Fatalf("bindings were not cleared: %v", got)
	}
}

// 写入之后同一个进程立刻生效，不用等下一次轮询。
func TestRBACWritesTakeEffectAtOnce(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacSeedOrg(t, s)
	alice := rbacPutUser(t, s, "alice", 0)
	members := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "alice", Name: "Alice"}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if s.ProjectAllowed(alice.ID, domain.RBACPermProjectRead, "p1") {
		t.Fatal("nothing is granted yet")
	}
	role, err := s.SaveRole(domain.RBACRole{Name: "员工", Permissions: []string{domain.RBACPermProjectRead}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetProjectDepartments("p1", []string{"dingtalk:3"}, 1); err != nil {
		t.Fatal(err)
	}
	if !s.ProjectAllowed(alice.ID, domain.RBACPermProjectRead, "p1") {
		t.Fatal("a saved role and binding must apply at once")
	}
	if err := s.DeleteRole(role.ID); err != nil {
		t.Fatal(err)
	}
	if s.ProjectAllowed(alice.ID, domain.RBACPermProjectRead, "p1") {
		t.Fatal("a deleted role must stop applying at once")
	}
}
