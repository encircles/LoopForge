package domain

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// 组织：示例公司(1) → 研发中心(2) → 平台组(3)、测试组(4) → 测试一组(6)；示例公司 → 财务部(5)、已撤并(7，停用)。
func rbacFixture(members ...RBACMember) RBACState {
	dept := func(id, parent, name string, depth int, active bool) RBACDepartment {
		return RBACDepartment{ID: id, Source: RBACSourceDingTalk, ExternalID: strings.TrimPrefix(id, "dingtalk:"), ParentID: parent, Name: name, Depth: depth, Active: active}
	}
	roles := []RBACRole{
		{ID: "employee", Name: "员工", Permissions: []string{RBACPermProjectRead}, DataScope: RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}},
		{ID: "head", Name: "负责人", Permissions: []string{RBACPermProjectWrite}, DataScope: RBACScopeDeptAndChildren, UserIDs: []int64{12}},
		{ID: "qa", Name: "测试可写", Permissions: []string{RBACPermProjectWrite}, DataScope: RBACScopeDept, DepartmentIDs: []string{"dingtalk:4"}},
		{ID: "ops", Name: "运维", Permissions: []string{RBACPermPlatformAdmin}, DataScope: RBACScopeAll, UserIDs: []int64{99}},
	}
	departments := []RBACDepartment{
		dept("dingtalk:1", "", "示例公司", 0, true),
		dept("dingtalk:2", "dingtalk:1", "研发中心", 1, true),
		dept("dingtalk:3", "dingtalk:2", "平台组", 2, true),
		dept("dingtalk:4", "dingtalk:2", "测试组", 2, true),
		dept("dingtalk:5", "dingtalk:1", "财务部", 1, true),
		dept("dingtalk:6", "dingtalk:4", "测试一组", 3, true),
		dept("dingtalk:7", "dingtalk:1", "已撤并", 1, false),
	}
	projects := map[string][]string{
		"allhands": {"dingtalk:1"}, "rd-shared": {"dingtalk:2"}, "core": {"dingtalk:3"},
		"qa": {"dingtalk:4"}, "finance": {"dingtalk:5"}, "ghost": {"dingtalk:9"},
	}
	return NewRBACState(7, roles, departments, members, projects)
}

var rbacFixtureMembers = []RBACMember{
	{DepartmentID: "dingtalk:3", ExternalUserID: "alice", UserID: 11},
	{DepartmentID: "dingtalk:2", ExternalUserID: "bob", UserID: 12},
	{DepartmentID: "dingtalk:2", ExternalUserID: "dave", UserID: 18},
	{DepartmentID: "dingtalk:5", ExternalUserID: "carol", UserID: 13},
	{DepartmentID: "dingtalk:6", ExternalUserID: "erin", UserID: 15},
	{DepartmentID: "dingtalk:7", ExternalUserID: "gone", UserID: 16},
	{DepartmentID: "dingtalk:9", ExternalUserID: "lost", UserID: 17},
}

func TestRBACRoleValidate(t *testing.T) {
	read := []string{RBACPermProjectRead}
	cases := []struct {
		name string
		in   RBACRole
		want error
	}{
		{"名称为空", RBACRole{Permissions: read, DataScope: RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}}, ErrRBACRoleNameRequired},
		{"名称过长", RBACRole{Name: strings.Repeat("长", 65), Permissions: read, DataScope: RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}}, ErrRBACRoleNameTooLong},
		{"未知权限", RBACRole{Name: "x", Permissions: []string{"project.delete"}, DataScope: RBACScopeDept, DepartmentIDs: []string{"dingtalk:1"}}, ErrRBACPermissionUnknown},
		{"没有权限", RBACRole{Name: "x", DataScope: RBACScopeDept, UserIDs: []int64{1}}, ErrRBACRoleNoPermission},
		{"没有分配", RBACRole{Name: "x", Permissions: read, DataScope: RBACScopeDept}, ErrRBACRoleNoAssignment},
		{"无效范围", RBACRole{Name: "x", Permissions: read, DataScope: "custom", UserIDs: []int64{1}}, ErrRBACScopeInvalid},
	}
	for _, tc := range cases {
		if _, err := tc.in.Validate(); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, err)
		}
	}
	got, err := RBACRole{Name: "  运维  ", Description: " 维护 ", Permissions: []string{RBACPermProjectWrite, RBACPermProjectWrite, " "}, DataScope: RBACScopeDept, DepartmentIDs: []string{" dingtalk:1 ", "dingtalk:1", ""}, UserIDs: []int64{3, 3, 0}}.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "运维" || got.Description != "维护" {
		t.Fatalf("name/description not trimmed: %+v", got)
	}
	if len(got.Permissions) != 1 || got.Permissions[0] != RBACPermProjectWrite {
		t.Fatalf("permissions not deduplicated: %v", got.Permissions)
	}
	if len(got.DepartmentIDs) != 1 || got.DepartmentIDs[0] != "dingtalk:1" {
		t.Fatalf("departments not deduplicated: %v", got.DepartmentIDs)
	}
	if len(got.UserIDs) != 1 || got.UserIDs[0] != 3 {
		t.Fatalf("users not deduplicated: %v", got.UserIDs)
	}
	admin, err := RBACRole{Name: "管理员", Permissions: []string{RBACPermPlatformAdmin}, DataScope: RBACScopeDept, UserIDs: []int64{1}}.Validate()
	if err != nil || admin.DataScope != RBACScopeAll {
		t.Fatalf("platform.admin role must use scope all: %+v %v", admin, err)
	}
	long, err := RBACRole{Name: "说明很长", Description: strings.Repeat("字", 300), Permissions: read, DataScope: RBACScopeAll, UserIDs: []int64{1}}.Validate()
	if err != nil || utf8.RuneCountInString(long.Description) != 255 {
		t.Fatalf("a description is cut at 255 characters: %d %v", utf8.RuneCountInString(long.Description), err)
	}
}

func TestRBACNormalizers(t *testing.T) {
	for raw, want := range map[string]string{"": RBACScopeAll, " DEPT ": RBACScopeDept, "dept_and_children": RBACScopeDeptAndChildren} {
		if got, ok := NormalizeRBACScope(raw); !ok || got != want {
			t.Errorf("NormalizeRBACScope(%q) = %q %v, want %q", raw, got, ok, want)
		}
	}
	if _, ok := NormalizeRBACScope("none"); ok {
		t.Error("scope none is not supported")
	}
	for raw, want := range map[string]string{"": RBACMatchByLoginName, "STAFF_ID": RBACMatchByStaffID} {
		if got, ok := NormalizeRBACMatchBy(raw); !ok || got != want {
			t.Errorf("NormalizeRBACMatchBy(%q) = %q %v, want %q", raw, got, ok, want)
		}
	}
	if _, ok := NormalizeRBACMatchBy("email"); ok {
		t.Error("match by email is not supported")
	}
	for minutes, want := range map[int]bool{0: true, 30: true, 60: true, 360: true, 1440: true, 15: false, -1: false} {
		if RBACSyncIntervalAllowed(minutes) != want {
			t.Errorf("RBACSyncIntervalAllowed(%d) = %v", minutes, !want)
		}
	}
	if !RBACPermissionKnown(RBACPermProjectWrite) || RBACPermissionKnown("project.delete") {
		t.Error("RBACPermissionKnown is wrong")
	}
}

func TestRBACHasPermission(t *testing.T) {
	s := rbacFixture(rbacFixtureMembers...)
	for _, tc := range []struct {
		user int64
		perm string
		want bool
		why  string
	}{
		{11, RBACPermProjectRead, true, "分配给公司的角色覆盖下级部门的成员"},
		{11, RBACPermProjectWrite, false, "员工角色没有可写"},
		{11, RBACPermPlatformAdmin, false, "没有任何角色授予平台管理"},
		{12, RBACPermProjectRead, true, "可写蕴含只读"},
		{12, RBACPermProjectWrite, true, "直接分配给成员"},
		{13, RBACPermProjectRead, true, "财务部成员"},
		{15, RBACPermProjectWrite, true, "分配给测试组的角色覆盖它的下级部门"},
		{16, RBACPermProjectRead, false, "所在部门已停用"},
		{17, RBACPermProjectRead, false, "所在部门不在组织里"},
		{99, RBACPermPlatformAdmin, true, "平台管理"},
		{99, RBACPermProjectWrite, true, "平台管理蕴含全部权限"},
		{77, RBACPermProjectRead, false, "没有任何角色"},
		{12, "project.delete", false, "未知权限"},
		{0, RBACPermProjectRead, false, "没有用户"},
	} {
		if got := s.HasPermission(tc.user, tc.perm); got != tc.want {
			t.Errorf("user %d %s = %v, want %v (%s)", tc.user, tc.perm, got, tc.want, tc.why)
		}
	}
	if roles := s.RolesOf(11); len(roles) != 1 || roles[0].ID != "employee" {
		t.Fatalf("alice must hold only the employee role: %+v", roles)
	}
}

func TestRBACProjectScope(t *testing.T) {
	s := rbacFixture(rbacFixtureMembers...)
	project := func(id string) []string { return s.ProjectDepartments[id] }
	if _, ok := s.ProjectDepartments["ghost"]; ok {
		t.Fatal("a binding to a department that is not in the organization must not enter the snapshot")
	}
	for _, tc := range []struct {
		user    int64
		perm    string
		project string
		want    bool
		why     string
	}{
		{11, RBACPermProjectRead, "allhands", true, "挂在上级部门"},
		{11, RBACPermProjectRead, "rd-shared", true, "挂在上级部门"},
		{11, RBACPermProjectRead, "core", true, "挂在本部门"},
		{11, RBACPermProjectRead, "qa", false, "挂在兄弟部门"},
		{11, RBACPermProjectRead, "finance", false, "挂在别的分支"},
		{11, RBACPermProjectWrite, "core", false, "没有可写权限"},
		{12, RBACPermProjectWrite, "qa", true, "负责人：本人部门的下级"},
		{12, RBACPermProjectWrite, "finance", false, "负责人：别的分支"},
		{13, RBACPermProjectRead, "finance", true, "挂在本部门"},
		{13, RBACPermProjectRead, "core", false, "挂在别的分支"},
		{18, RBACPermProjectRead, "allhands", true, "研发中心成员：挂在上级部门"},
		{18, RBACPermProjectRead, "qa", false, "部门范围不含下级部门的项目"},
		{15, RBACPermProjectWrite, "qa", true, "测试一组成员：挂在上级部门"},
		{15, RBACPermProjectWrite, "core", false, "测试一组成员：别的分支"},
		{16, RBACPermProjectRead, "allhands", false, "所在部门已停用"},
		{99, RBACPermProjectRead, "finance", true, "平台管理：全部项目"},
	} {
		if got := s.ProjectScope(tc.user, tc.perm).Allows(project(tc.project)); got != tc.want {
			t.Errorf("user %d %s %s = %v, want %v (%s)", tc.user, tc.perm, tc.project, got, tc.want, tc.why)
		}
	}
	if s.ProjectScope(77, RBACPermProjectRead).Allows(project("core")) {
		t.Fatal("a user without roles has no project")
	}
}

func TestRBACScopeSurvivesParentCycle(t *testing.T) {
	departments := []RBACDepartment{
		{ID: "a", ParentID: "b", Name: "A", Active: true},
		{ID: "b", ParentID: "a", Name: "B", Active: true},
	}
	roles := []RBACRole{{ID: "r", Permissions: []string{RBACPermProjectRead}, DataScope: RBACScopeDeptAndChildren, DepartmentIDs: []string{"a"}}}
	s := NewRBACState(1, roles, departments, []RBACMember{{DepartmentID: "a", UserID: 1}}, nil)
	scope := s.ProjectScope(1, RBACPermProjectRead)
	if !scope.Departments["a"] || !scope.Departments["b"] {
		t.Fatalf("a parent cycle must not hang or drop departments: %v", scope.Departments)
	}
	if own := s.ProjectScope(1, RBACPermProjectRead); own.All {
		t.Fatal("walking out of a parent cycle must not widen the scope to every project")
	}
}
