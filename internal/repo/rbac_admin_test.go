package repo

import (
	"testing"
	"time"

	"agentflow/internal/domain"
)

func TestRBACRoleGrantsPlatformAdmin(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	now := time.Now().UTC()
	members := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "alice", Name: "Alice"}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRole(domain.RBACRole{Name: "平台运维", Permissions: []string{domain.RBACPermPlatformAdmin}, DataScope: domain.RBACScopeAll, DepartmentIDs: []string{"dingtalk:1"}}, 1); err != nil {
		t.Fatal(err)
	}

	// 账号还不存在：外部人员未匹配，不是管理员。
	if s.IsPlatformAdmin("alice") {
		t.Fatal("an unmatched external user must not be an administrator")
	}
	// 账号写入后立即匹配到部门，从而持有角色。
	if err := s.PutUser(domain.User{LoginName: "alice", ChineseName: "Alice"}); err != nil {
		t.Fatal(err)
	}
	if !s.IsPlatformAdmin("alice") {
		t.Fatal("a platform.admin role assigned to the department must make alice an administrator")
	}
	alice, _ := s.UserByLoginName("alice")
	if !s.ProjectAllowed(alice.ID, domain.RBACPermProjectRead, "anything") {
		t.Fatal("platform.admin implies every permission")
	}

	// 下一次同步时 alice 离开部门：失去管理员。快照里保留另一名成员，否则会被空结果保护拒绝。
	left := []domain.RBACMember{{DepartmentID: "dingtalk:5", ExternalUserID: "bob", Name: "Bob"}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, left...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	if s.IsPlatformAdmin("alice") {
		t.Fatal("leaving the department must end the granted role")
	}

	// 白名单管理员不受影响。
	t.Setenv("AGENTFLOW_PLATFORM_ADMINS", "root")
	if !s.IsPlatformAdmin("root") {
		t.Fatal("an allowlisted administrator must stay an administrator")
	}
}

func TestRBACDisabledKeepsLegacyAdminRule(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacDropTables(t, s)
	if err := s.SetUserPlatformRole(1, domain.PlatformRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if !s.IsPlatformAdmin("demo-owner") {
		t.Fatal("the legacy administrator rule must not depend on RBAC tables")
	}
	if s.IsPlatformAdmin("nobody") {
		t.Fatal("an unknown login is not an administrator")
	}
	// 账号写入在开关关闭时也不触碰 RBAC 表。
	if err := s.PutUser(domain.User{LoginName: "newcomer"}); err != nil {
		t.Fatal(err)
	}
}

// 同步来源配置为按工号匹配时，新账号按工号关联到未匹配的外部人员。
func TestRBACUserLinkedMatchesByStaffID(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	if err := s.DB.Create(&rbacSyncSourceRow{ID: domain.RBACSourceDingTalk, Kind: domain.RBACSourceDingTalk, MatchBy: domain.RBACMatchByStaffID}).Error; err != nil {
		t.Fatal(err)
	}
	members := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "7", Name: "Bob"}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	bob := rbacPutUser(t, s, "bob", 7)
	if got := rbacMemberUserID(t, s, "dingtalk:3", "7"); got != bob.ID {
		t.Fatalf("a new account must be linked by its staff id: user %d, want %d", got, bob.ID)
	}
}

// RBAC 表不可用时，写入账号照常成功：关联失败只是留到下一次同步再补。
func TestRBACPutUserSurvivesMissingRBACTables(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	rbacDropTables(t, s)
	if err := s.SetUserPlatformRole(1, domain.PlatformRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.PutUser(domain.User{LoginName: "newcomer", StaffID: 9}); err != nil {
		t.Fatalf("PutUser must not depend on RBAC tables: %v", err)
	}
	if !s.IsPlatformAdmin("demo-owner") {
		t.Fatal("the legacy administrator rule must not depend on RBAC tables")
	}
}
