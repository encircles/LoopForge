package repo

import (
	"testing"
	"time"

	"agentflow/internal/domain"

	"gorm.io/gorm"
)

func rbacEnable(t *testing.T) {
	t.Helper()
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
}

func rbacDropTables(t *testing.T, s *Store) {
	t.Helper()
	for _, table := range []string{"rbac_project_departments", "rbac_department_members", "rbac_external_identities", "rbac_roles", "rbac_departments", "rbac_sync_sources", "rbac_meta"} {
		if err := s.DB.Exec("DROP TABLE " + table).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// 部门 示例公司(1) → 平台组(3)；用户 1 在平台组；角色「员工」只读、范围 dept、分配给示例公司；项目 p1 挂平台组，p2 挂一个不存在的部门。
func rbacSeedRows(t *testing.T, s *Store) {
	t.Helper()
	now := time.Now().UTC()
	for _, row := range []rbacDepartmentRow{
		{ID: "dingtalk:1", Source: domain.RBACSourceDingTalk, ExternalID: "1", Name: "示例公司", Path: stringPtr("示例公司"), Active: true, Created: &now, Updated: &now},
		{ID: "dingtalk:3", Source: domain.RBACSourceDingTalk, ExternalID: "3", ParentID: "dingtalk:1", Name: "平台组", Path: stringPtr("示例公司 / 平台组"), Depth: 1, Active: true, Created: &now, Updated: &now},
	} {
		if err := s.DB.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DB.Create(&rbacDepartmentMemberRow{DepartmentID: "dingtalk:3", ExternalUserID: "demo-owner", Source: domain.RBACSourceDingTalk, Name: "项目负责人", UserID: 1, Created: &now, Updated: &now}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&rbacRoleRow{ID: "employee", Name: "员工", Permissions: mustJSON([]string{domain.RBACPermProjectRead}), DataScope: domain.RBACScopeDept, DepartmentIDs: mustJSON([]string{"dingtalk:1"}), Created: &now, Updated: &now}).Error; err != nil {
		t.Fatal(err)
	}
	for _, binding := range []rbacProjectDepartmentRow{
		{ProjectID: "p1", DepartmentID: "dingtalk:3", Created: &now},
		{ProjectID: "p2", DepartmentID: "dingtalk:9", Created: &now},
	} {
		if err := s.DB.Create(&binding).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func rbacHasRole(s domain.RBACState, id string) bool {
	for _, role := range s.Roles {
		if role.ID == id {
			return true
		}
	}
	return false
}

func TestRBACDisabledTouchesNothing(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacDropTables(t, s) // 表都不在了还能平静地回答“不允许”，说明没有访问数据库。
	if s.HasPermission(1, domain.RBACPermPlatformAdmin) || s.ProjectAllowed(1, domain.RBACPermProjectRead, "platform") {
		t.Fatal("RBAC must grant nothing while disabled")
	}
	if _, ok := s.Snapshot(); ok {
		t.Fatal("Snapshot must report unavailable while disabled")
	}
	if s.ProjectDepartments("platform") != nil {
		t.Fatal("ProjectDepartments must stay empty while disabled")
	}
}

func TestRBACLoadFailureGrantsNothing(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	rbacDropTables(t, s)
	if _, ok := s.Snapshot(); ok {
		t.Fatal("a failed load must not produce a snapshot")
	}
	if s.HasPermission(1, domain.RBACPermPlatformAdmin) || s.ProjectAllowed(1, domain.RBACPermProjectRead, "platform") || s.ProjectWritable(1, domain.Project{ID: "platform"}) {
		t.Fatal("a failed load must grant nothing")
	}
}

func TestRBACSnapshotReloadsOnRevisionChange(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	rbacSeedRows(t, s)
	clock := time.Now().UTC()
	s.RbacRepo.now = func() time.Time { return clock }
	if snap, ok := s.Snapshot(); !ok || rbacHasRole(snap, "ops") {
		t.Fatalf("the first load must see the seeded rows only: ok=%v", ok)
	}

	// 另一个副本直接写了角色表，但没有经过 bumpRevision：轮询间隔内本副本看不到。
	now := clock
	if err := s.DB.Create(&rbacRoleRow{ID: "ops", Name: "运维", Permissions: mustJSON([]string{domain.RBACPermPlatformAdmin}), DataScope: domain.RBACScopeAll, UserIDs: mustJSON([]int64{1}), Created: &now, Updated: &now}).Error; err != nil {
		t.Fatal(err)
	}
	if snap, _ := s.Snapshot(); rbacHasRole(snap, "ops") {
		t.Fatal("a write must not appear before the poll interval")
	}
	clock = clock.Add(6 * time.Second)
	if snap, _ := s.Snapshot(); rbacHasRole(snap, "ops") {
		t.Fatal("an unchanged revision must keep the cached snapshot")
	}
	if err := s.DB.Transaction(func(tx *gorm.DB) error { return s.RbacRepo.bumpRevision(tx, clock) }); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(6 * time.Second)
	if snap, _ := s.Snapshot(); !rbacHasRole(snap, "ops") {
		t.Fatal("a bumped revision must reload the snapshot")
	}
	if !s.HasPermission(1, domain.RBACPermPlatformAdmin) {
		t.Fatal("the reloaded snapshot must grant the new role")
	}
}

func TestRBACProjectAccess(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	rbacSeedRows(t, s)
	for _, tc := range []struct {
		user    int64
		perm    string
		project string
		want    bool
		why     string
	}{
		{1, domain.RBACPermProjectRead, "p1", true, "挂在本部门"},
		{1, domain.RBACPermProjectRead, "platform", false, "没有挂任何部门"},
		{1, domain.RBACPermProjectRead, "p2", false, "挂在不存在的部门上"},
		{1, domain.RBACPermProjectWrite, "p1", false, "只读角色"},
		{2, domain.RBACPermProjectRead, "p1", false, "不在组织里"},
	} {
		if got := s.ProjectAllowed(tc.user, tc.perm, tc.project); got != tc.want {
			t.Errorf("user %d %s %s = %v, want %v (%s)", tc.user, tc.perm, tc.project, got, tc.want, tc.why)
		}
	}
	p := domain.Project{ID: "p1", OwnerID: 2, Members: []domain.ProjectMember{{UserID: 3, Role: domain.ProjectRoleViewer}, {UserID: 4, Role: domain.ProjectRoleMember}}}
	if !s.ProjectReadable(3, p) || s.ProjectWritable(3, p) {
		t.Error("legacy viewer reads but does not write")
	}
	if !s.ProjectWritable(4, p) || !s.ProjectReadable(2, p) {
		t.Error("legacy member and owner keep their access")
	}
	if !s.ProjectReadable(1, p) || s.ProjectWritable(1, p) {
		t.Error("RBAC read adds to the legacy rules; write stays closed")
	}
	if got := s.ProjectDepartments("p1"); len(got) != 1 || got[0] != "dingtalk:3" {
		t.Fatalf("ProjectDepartments(p1) = %v", got)
	}
	if got := s.ProjectDepartments("p2"); len(got) != 0 {
		t.Fatalf("a binding to an unknown department is ignored: %v", got)
	}
	if s.ProjectDepartments("missing") != nil {
		t.Fatal("an unbound project has no departments")
	}
}

func TestSetCredentialKeyringReachesRBAC(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.SetCredentialKeyring(nil)
	if s.RbacRepo.rbacKeyring() != nil {
		t.Fatal("SetCredentialKeyring(nil) must reach RbacRepo")
	}
	s.SetCredentialKeyring(testCredentialKeyring)
	if s.RbacRepo.rbacKeyring() == nil {
		t.Fatal("SetCredentialKeyring must reach RbacRepo")
	}
}
