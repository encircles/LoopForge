package repo

import (
	"errors"
	"testing"
	"time"

	"agentflow/internal/domain"
)

func rbacOrgSnapshot(departments []domain.RBACDepartment, members ...domain.RBACMember) domain.RBACOrgSnapshot {
	return domain.RBACOrgSnapshot{Source: domain.RBACSourceDingTalk, Departments: departments, Members: members, FetchedAt: time.Now().UTC()}
}

var rbacOrgDepartments = []domain.RBACDepartment{
	{ID: "dingtalk:1", Source: domain.RBACSourceDingTalk, ExternalID: "1", Name: "示例公司", Path: "示例公司", Active: true},
	{ID: "dingtalk:3", Source: domain.RBACSourceDingTalk, ExternalID: "3", ParentID: "dingtalk:1", Name: "平台组", Path: "示例公司 / 平台组", Depth: 1, Active: true},
	{ID: "dingtalk:5", Source: domain.RBACSourceDingTalk, ExternalID: "5", ParentID: "dingtalk:1", Name: "财务部", Path: "示例公司 / 财务部", Depth: 1, Active: true},
}

func rbacMemberUserID(t *testing.T, s *Store, dept, external string) int64 {
	t.Helper()
	var row rbacDepartmentMemberRow
	if err := s.DB.Where("department_id = ? AND external_user_id = ?", dept, external).Take(&row).Error; err != nil {
		t.Fatalf("member %s/%s: %v", dept, external, err)
	}
	return row.UserID
}

func rbacPutUser(t *testing.T, s *Store, login string, staffID int) domain.User {
	t.Helper()
	if err := s.PutUser(domain.User{LoginName: login, StaffID: staffID, ChineseName: login}); err != nil {
		t.Fatal(err)
	}
	user, _ := s.UserByLoginName(login)
	return user
}

func TestUserIdentityRefs(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	alice := rbacPutUser(t, s, "alice", 0)
	bob := rbacPutUser(t, s, "bob", 7)
	demoOwner, _ := s.UserByLoginName("demo-owner")
	want := []domain.UserIdentityRef{
		{UserID: demoOwner.ID, LoginName: "demo-owner", StaffID: demoOwner.StaffID},
		{UserID: alice.ID, LoginName: "alice"},
		{UserID: bob.ID, LoginName: "bob", StaffID: 7},
	}
	got := s.UserIdentityRefs()
	if len(got) != len(want) {
		t.Fatalf("UserIdentityRefs = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("UserIdentityRefs[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRBACApplyOrgSnapshotMatchesUsers(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	alice := rbacPutUser(t, s, "alice", 0)
	bob := rbacPutUser(t, s, "bob", 7)
	demoOwner, _ := s.UserByLoginName("demo-owner")
	now := time.Now().UTC()
	snapshot := func(matchBy string) domain.RBACSyncCounts {
		t.Helper()
		members := []domain.RBACMember{
			{DepartmentID: "dingtalk:3", ExternalUserID: "ALICE", Name: "Alice"},
			{DepartmentID: "dingtalk:3", ExternalUserID: "7", Name: "Bob"},
			{DepartmentID: "dingtalk:5", ExternalUserID: "Demo-Owner", Name: "项目负责人"},
			{DepartmentID: "dingtalk:5", ExternalUserID: "nobody", Name: "Nobody"},
		}
		counts, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), matchBy, s.UserIdentityRefs(), now)
		if err != nil {
			t.Fatal(err)
		}
		return counts
	}

	// 按工号匹配：外部标识必须与工号的十进制字符串完全相同。
	if counts := snapshot(domain.RBACMatchByStaffID); counts != (domain.RBACSyncCounts{Departments: 3, Members: 4, Matched: 1, Unmatched: 3}) {
		t.Fatalf("match by staff id: %+v", counts)
	}
	if got := rbacMemberUserID(t, s, "dingtalk:3", "7"); got != bob.ID {
		t.Fatalf("staff id match: user %d, want %d", got, bob.ID)
	}
	// 按登录名匹配时忽略大小写。
	if counts := snapshot(domain.RBACMatchByLoginName); counts.Matched != 2 ||
		rbacMemberUserID(t, s, "dingtalk:3", "ALICE") != alice.ID || rbacMemberUserID(t, s, "dingtalk:5", "Demo-Owner") != demoOwner.ID {
		t.Fatalf("match by login name: %+v", counts)
	}

	// 手工绑定立即生效，并且优先于自动匹配。
	if err := s.BindIdentity(domain.RBACSourceDingTalk, "7", alice.ID, 9, now); err != nil {
		t.Fatal(err)
	}
	if got := rbacMemberUserID(t, s, "dingtalk:3", "7"); got != alice.ID {
		t.Fatalf("a binding must apply at once: user %d", got)
	}
	if err := s.BindIdentity(domain.RBACSourceDingTalk, "missing", alice.ID, 9, now); !errors.Is(err, ErrRBACIdentityUnknown) {
		t.Fatalf("binding an unknown external user: %v", err)
	}
	if counts := snapshot(domain.RBACMatchByStaffID); counts.Matched != 1 || rbacMemberUserID(t, s, "dingtalk:3", "7") != alice.ID {
		t.Fatalf("a manual binding must win over automatic matching: %+v", counts)
	}

	// 解绑后回到自动匹配。
	if err := s.UnbindIdentity(domain.RBACSourceDingTalk, "7", domain.RBACMatchByStaffID, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	if got := rbacMemberUserID(t, s, "dingtalk:3", "7"); got != bob.ID {
		t.Fatalf("unbinding must fall back to automatic matching: user %d", got)
	}
	if err := s.UnbindIdentity(domain.RBACSourceDingTalk, "7", domain.RBACMatchByStaffID, s.UserIdentityRefs(), now); !errors.Is(err, ErrRBACIdentityUnknown) {
		t.Fatalf("unbinding a user without a binding: %v", err)
	}
}

func TestRBACApplyOrgSnapshotAppliesChanges(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	alice := rbacPutUser(t, s, "alice", 0)
	rbacPutUser(t, s, "carol", 0)
	now := time.Now().UTC()
	first := []domain.RBACMember{
		{DepartmentID: "dingtalk:3", ExternalUserID: "alice", Name: "Alice"},
		{DepartmentID: "dingtalk:5", ExternalUserID: "carol", Name: "Carol"},
	}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, first...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	var rootBefore rbacDepartmentRow
	if err := s.DB.Where("id = ?", "dingtalk:1").Take(&rootBefore).Error; err != nil {
		t.Fatal(err)
	}

	// 第二次同步：平台组改名，财务部消失，Alice 调到示例公司，新增 Dan。
	changed := []domain.RBACDepartment{
		{ID: "dingtalk:1", Source: domain.RBACSourceDingTalk, ExternalID: "1", Name: "示例公司", Path: "示例公司", Active: true},
		{ID: "dingtalk:3", Source: domain.RBACSourceDingTalk, ExternalID: "3", ParentID: "dingtalk:1", Name: "平台工程组", Path: "示例公司 / 平台工程组", Depth: 1, Active: true},
	}
	second := []domain.RBACMember{
		{DepartmentID: "dingtalk:1", ExternalUserID: "alice", Name: "Alice"},
		{DepartmentID: "dingtalk:1", ExternalUserID: "dan", Name: "Dan"},
	}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(changed, second...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var finance rbacDepartmentRow
	if err := s.DB.Where("id = ?", "dingtalk:5").Take(&finance).Error; err != nil || finance.Active {
		t.Fatalf("a missing department must be kept but inactive: %+v %v", finance, err)
	}
	var platform rbacDepartmentRow
	if err := s.DB.Where("id = ?", "dingtalk:3").Take(&platform).Error; err != nil || platform.Name != "平台工程组" {
		t.Fatalf("a renamed department must be updated: %+v %v", platform, err)
	}
	var rootAfter rbacDepartmentRow
	if err := s.DB.Where("id = ?", "dingtalk:1").Take(&rootAfter).Error; err != nil || !rootAfter.Updated.Equal(*rootBefore.Updated) {
		t.Fatal("an unchanged department must not be rewritten")
	}
	var count int64
	s.DB.Model(&rbacDepartmentMemberRow{}).Where("department_id = ?", "dingtalk:5").Count(&count)
	if count != 0 {
		t.Fatalf("members of a missing department must be removed: %d", count)
	}
	s.DB.Model(&rbacDepartmentMemberRow{}).Where("department_id = ? AND external_user_id = ?", "dingtalk:3", "alice").Count(&count)
	if count != 0 {
		t.Fatal("a member who left a department must be removed from it")
	}
	if got := rbacMemberUserID(t, s, "dingtalk:1", "alice"); got != alice.ID {
		t.Fatalf("moved member must keep the match: %d", got)
	}
	s.DB.Model(&rbacDepartmentMemberRow{}).Where("external_user_id = ?", "carol").Count(&count)
	if count != 0 {
		t.Fatalf("a member whose department disappeared must be removed: %d rows", count)
	}
}

func TestRBACApplyOrgSnapshotRejectsEmpty(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacPutUser(t, s, "alice", 0)
	now := time.Now().UTC()
	members := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "alice", Name: "Alice"}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	empty := rbacOrgSnapshot(rbacOrgDepartments)
	if _, err := s.ApplyOrgSnapshot(empty, domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); !errors.Is(err, ErrRBACEmptySync) {
		t.Fatalf("an empty organization must be rejected: %v", err)
	}
	var count int64
	s.DB.Model(&rbacDepartmentMemberRow{}).Count(&count)
	if count != 1 {
		t.Fatalf("the rejected sync must leave the organization intact: %d members", count)
	}
}

func TestRBACUnmatchedMembersPages(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacPutUser(t, s, "alice", 0)
	now := time.Now().UTC()
	members := []domain.RBACMember{
		{DepartmentID: "dingtalk:3", ExternalUserID: "u1", Name: "张三"},
		{DepartmentID: "dingtalk:3", ExternalUserID: "u2", Name: "李四"},
		{DepartmentID: "dingtalk:5", ExternalUserID: "u2", Name: "李四"},
		{DepartmentID: "dingtalk:5", ExternalUserID: "u3", Name: "王五"},
		{DepartmentID: "dingtalk:5", ExternalUserID: "alice", Name: "Alice"},
	}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	items, total, err := s.UnmatchedMembers("", 0, 2)
	if err != nil || total != 3 || len(items) != 2 {
		t.Fatalf("first page: %d items of %d, %v", len(items), total, err)
	}
	if ids := items[1].DepartmentIDs; len(ids) != 2 || ids[0] != "dingtalk:3" || ids[1] != "dingtalk:5" {
		t.Fatalf("a person in two departments is one entry listing both: %v", ids)
	}
	items, total, err = s.UnmatchedMembers("", 2, 2)
	if err != nil || total != 3 || len(items) != 1 || items[0].ExternalUserID != "u3" || len(items[0].DepartmentIDs) != 1 {
		t.Fatalf("second page: %+v of %d, %v", items, total, err)
	}
	if items, total, err = s.UnmatchedMembers("张", 0, 50); err != nil || total != 1 || items[0].Name != "张三" {
		t.Fatalf("query by name: %+v %d %v", items, total, err)
	}
	if counts := s.DepartmentMemberCounts(); counts["dingtalk:3"] != 0 || counts["dingtalk:5"] != 1 {
		t.Fatalf("only matched members are counted, per department: %v", counts)
	}
}

// 每次同步都重新匹配全部成员：名单没变，也要把后来注册的账号对上。
func TestRBACApplyOrgSnapshotRematchesNewAccounts(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	now := time.Now().UTC()
	members := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "alice", Name: "Alice"}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now); err != nil {
		t.Fatal(err)
	}
	if got := rbacMemberUserID(t, s, "dingtalk:3", "alice"); got != 0 {
		t.Fatalf("before the account exists the member is unmatched: %d", got)
	}
	alice := rbacPutUser(t, s, "alice", 0)
	s.DB.Model(&rbacDepartmentMemberRow{}).Where("external_user_id = ?", "alice").Update("user_id", 0) // 模拟账号在同步之后才注册
	counts, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByLoginName, s.UserIdentityRefs(), now)
	if err != nil || counts.Matched != 1 {
		t.Fatalf("the next sync must match the new account: %+v %v", counts, err)
	}
	if got := rbacMemberUserID(t, s, "dingtalk:3", "alice"); got != alice.ID {
		t.Fatalf("user %d, want %d", got, alice.ID)
	}
}

// 一个工号对应多个账号时不能猜，按工号不自动匹配。
func TestRBACApplyOrgSnapshotIgnoresAmbiguousStaffID(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacPutUser(t, s, "bob", 7)
	rbacPutUser(t, s, "bobby", 7)
	members := []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "7", Name: "Bob"}}
	counts, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(rbacOrgDepartments, members...), domain.RBACMatchByStaffID, s.UserIdentityRefs(), time.Now().UTC())
	if err != nil || counts.Matched != 0 || rbacMemberUserID(t, s, "dingtalk:3", "7") != 0 {
		t.Fatalf("an ambiguous staff id must match nobody: %+v %v", counts, err)
	}
}

// 父部门不在这次快照里时，部门按根部门保存。
func TestRBACApplyOrgSnapshotTreatsOrphanAsRoot(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	departments := []domain.RBACDepartment{{ID: "dingtalk:8", Source: domain.RBACSourceDingTalk, ExternalID: "8", ParentID: "dingtalk:999", Name: "新部门", Active: true}}
	if _, err := s.ApplyOrgSnapshot(rbacOrgSnapshot(departments), domain.RBACMatchByLoginName, s.UserIdentityRefs(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var row rbacDepartmentRow
	if err := s.DB.Where("id = ?", "dingtalk:8").Take(&row).Error; err != nil || row.ParentID != "" {
		t.Fatalf("an orphaned department must be stored as a root: %+v %v", row, err)
	}
}
