package domain

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Organization RBAC. Departments and members are synced read-only from an
// external directory, projects are attached to departments, and roles decide
// who may use a permission on which projects. RBAC only adds to the existing
// project rules; it never removes access.

const (
	RBACPermPlatformAdmin = "platform.admin"
	RBACPermProjectRead   = "project.read"
	RBACPermProjectWrite  = "project.write"

	RBACScopeAll             = "all"
	RBACScopeDept            = "dept"
	RBACScopeDeptAndChildren = "dept_and_children"

	RBACMatchByLoginName = "login_name"
	RBACMatchByStaffID   = "staff_id"

	RBACSourceDingTalk = "dingtalk"

	RBACSyncStatusRunning     = "running"
	RBACSyncStatusSuccess     = "success"
	RBACSyncStatusFailed      = "failed"
	RBACSyncStatusInterrupted = "interrupted"
)

// RBACSyncIntervals lists the automatic sync intervals an administrator may
// pick, in minutes. 0 means manual sync only.
var RBACSyncIntervals = []int{0, 30, 60, 360, 1440}

type RBACPermission struct {
	ID      string
	LabelZH string
	LabelEN string
	// Implies lists the permissions a grant of this one includes.
	Implies []string
}

// RBACPermissions is the permission catalog, in display order.
var RBACPermissions = []RBACPermission{
	{ID: RBACPermPlatformAdmin, LabelZH: "平台管理", LabelEN: "Platform admin", Implies: []string{RBACPermProjectRead, RBACPermProjectWrite}},
	{ID: RBACPermProjectRead, LabelZH: "项目只读", LabelEN: "Project read"},
	{ID: RBACPermProjectWrite, LabelZH: "项目可写", LabelEN: "Project write", Implies: []string{RBACPermProjectRead}},
}

var (
	ErrRBACRoleNameRequired  = errors.New("请填写角色名称")
	ErrRBACRoleNameTooLong   = errors.New("角色名称不能超过 64 个字符")
	ErrRBACRoleNoPermission  = errors.New("请至少为角色选择一项权限")
	ErrRBACRoleNoAssignment  = errors.New("请至少为角色分配一个部门或成员")
	ErrRBACPermissionUnknown = errors.New("未知的权限")
	ErrRBACScopeInvalid      = errors.New("无效的数据范围")
)

// RBACDepartment is one node of the synced organization. ID is "<source>:<external id>".
type RBACDepartment struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	ExternalID string `json:"externalId"`
	ParentID   string `json:"parentId,omitempty"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Depth      int    `json:"depth"`
	SortOrder  int    `json:"sortOrder"`
	Active     bool   `json:"active"`
}

// RBACMember places an external person in a department. UserID is 0 until the
// person is matched to a platform account.
type RBACMember struct {
	DepartmentID   string `json:"departmentId"`
	ExternalUserID string `json:"externalUserId"`
	Name           string `json:"name"`
	UserID         int64  `json:"userId"`
}

// RBACRole grants permissions to the users it names and to the members of the
// departments it is assigned to, sub-departments included.
type RBACRole struct {
	ID            string    `json:"id,omitempty"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	Permissions   []string  `json:"permissions"`
	DataScope     string    `json:"dataScope"`
	DepartmentIDs []string  `json:"departmentIds"`
	UserIDs       []int64   `json:"userIds"`
	CreatedBy     int64     `json:"createdBy,omitempty"`
	CreatedAt     time.Time `json:"createdAt,omitzero"`
	UpdatedAt     time.Time `json:"updatedAt,omitzero"`
}

// UserIdentityRef is the identity of a platform account, for matching
// accounts against an external directory.
type UserIdentityRef struct {
	UserID    int64
	LoginName string
	StaffID   int
}

// RBACOrgSnapshot is one complete organization as a Source fetched it.
type RBACOrgSnapshot struct {
	Source      string
	Departments []RBACDepartment
	Members     []RBACMember
	FetchedAt   time.Time
}

// RBACSyncCounts summarizes what a sync stored.
type RBACSyncCounts struct {
	Departments int `json:"departments"`
	Members     int `json:"members"`
	Matched     int `json:"matched"`
	Unmatched   int `json:"unmatched"`
}

// RBACUnmatchedMember is an external person no platform account matches yet.
type RBACUnmatchedMember struct {
	ExternalUserID string   `json:"externalUserId"`
	Name           string   `json:"name"`
	DepartmentIDs  []string `json:"departmentIds"`
}

// RBACSyncSource is the organization sync source as the management API shows
// it. The app secret is never part of this value; AppSecretConfigured says
// whether one is stored.
type RBACSyncSource struct {
	Kind                string `json:"kind"`
	AppKey              string `json:"appKey"`
	AppSecretConfigured bool   `json:"appSecretConfigured"`
	RootDepartmentID    string `json:"rootDepartmentId"`
	MatchBy             string `json:"matchBy"`
	// IntervalMinutes is the automatic sync interval; 0 means manual only.
	IntervalMinutes int `json:"intervalMinutes"`
	// Status is the outcome of the last sync: running, success, failed or
	// interrupted (running when its lease had already expired).
	Status         string         `json:"status"`
	LeaseUntil     *time.Time     `json:"leaseUntil,omitempty"`
	LastStartedAt  *time.Time     `json:"lastStartedAt,omitempty"`
	LastFinishedAt *time.Time     `json:"lastFinishedAt,omitempty"`
	LastError      string         `json:"lastError,omitempty"`
	LastCounts     RBACSyncCounts `json:"lastCounts"`
	UpdatedAt      time.Time      `json:"updatedAt,omitzero"`
}

// Configured reports whether a sync can be started with this source.
func (s RBACSyncSource) Configured() bool {
	return s.Kind != "" && strings.TrimSpace(s.AppKey) != "" && s.AppSecretConfigured
}

func RBACPermissionKnown(id string) bool {
	for _, permission := range RBACPermissions {
		if permission.ID == id {
			return true
		}
	}
	return false
}

// NormalizeRBACScope maps an empty value to all and reports whether the rest
// is one of the supported data scopes.
func NormalizeRBACScope(raw string) (string, bool) {
	switch scope := strings.ToLower(strings.TrimSpace(raw)); scope {
	case "":
		return RBACScopeAll, true
	case RBACScopeAll, RBACScopeDept, RBACScopeDeptAndChildren:
		return scope, true
	}
	return "", false
}

// NormalizeRBACMatchBy maps an empty value to login_name.
func NormalizeRBACMatchBy(raw string) (string, bool) {
	switch matchBy := strings.ToLower(strings.TrimSpace(raw)); matchBy {
	case "":
		return RBACMatchByLoginName, true
	case RBACMatchByLoginName, RBACMatchByStaffID:
		return matchBy, true
	}
	return "", false
}

func RBACSyncIntervalAllowed(minutes int) bool {
	return slices.Contains(RBACSyncIntervals, minutes)
}

const (
	rbacRoleNameMaxRunes        = 64
	rbacRoleDescriptionMaxRunes = 255
)

// Validate returns the normalized role, or an error when the role could not
// be stored or would grant nothing. A role that grants platform administration
// always uses the all scope.
func (role RBACRole) Validate() (RBACRole, error) {
	out := role
	out.Name = strings.TrimSpace(role.Name)
	switch {
	case out.Name == "":
		return RBACRole{}, ErrRBACRoleNameRequired
	case utf8.RuneCountInString(out.Name) > rbacRoleNameMaxRunes:
		return RBACRole{}, ErrRBACRoleNameTooLong
	}
	out.Description = strings.TrimSpace(role.Description)
	if description := []rune(out.Description); len(description) > rbacRoleDescriptionMaxRunes {
		out.Description = string(description[:rbacRoleDescriptionMaxRunes])
	}
	out.Permissions = nil
	for _, id := range role.Permissions {
		id = strings.TrimSpace(id)
		if id == "" || slices.Contains(out.Permissions, id) {
			continue
		}
		if !RBACPermissionKnown(id) {
			return RBACRole{}, fmt.Errorf("%w: %s", ErrRBACPermissionUnknown, id)
		}
		out.Permissions = append(out.Permissions, id)
	}
	if len(out.Permissions) == 0 {
		return RBACRole{}, ErrRBACRoleNoPermission
	}
	scope, ok := NormalizeRBACScope(role.DataScope)
	if !ok {
		return RBACRole{}, ErrRBACScopeInvalid
	}
	if slices.Contains(out.Permissions, RBACPermPlatformAdmin) {
		scope = RBACScopeAll
	}
	out.DataScope = scope
	out.DepartmentIDs = rbacCleanStrings(role.DepartmentIDs)
	out.UserIDs = nil
	for _, id := range role.UserIDs {
		if id > 0 && !slices.Contains(out.UserIDs, id) {
			out.UserIDs = append(out.UserIDs, id)
		}
	}
	if len(out.DepartmentIDs) == 0 && len(out.UserIDs) == 0 {
		return RBACRole{}, ErrRBACRoleNoAssignment
	}
	return out, nil
}

func rbacCleanStrings(values []string) []string {
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

// RBACProjectScope is the set of projects a user may use a permission on.
type RBACProjectScope struct {
	All         bool
	Departments map[string]bool
}

// Allows reports whether a project attached to departmentIDs is in scope.
func (scope RBACProjectScope) Allows(departmentIDs []string) bool {
	if scope.All {
		return true
	}
	for _, id := range departmentIDs {
		if scope.Departments[id] {
			return true
		}
	}
	return false
}

// RBACState is the in-memory state the permission math runs on. Only active
// departments and matched members take part.
type RBACState struct {
	Revision           int64
	Roles              []RBACRole
	Departments        []RBACDepartment
	ProjectDepartments map[string][]string

	departmentsByID map[string]RBACDepartment
	children        map[string][]string
	userDepartments map[int64][]string
}

func NewRBACState(revision int64, roles []RBACRole, departments []RBACDepartment, members []RBACMember, projectDepartments map[string][]string) RBACState {
	state := RBACState{
		Revision:           revision,
		Roles:              roles,
		Departments:        departments,
		ProjectDepartments: map[string][]string{},
		departmentsByID:    map[string]RBACDepartment{},
		children:           map[string][]string{},
		userDepartments:    map[int64][]string{},
	}
	for _, department := range departments {
		state.departmentsByID[department.ID] = department
	}
	for _, department := range departments {
		if !department.Active {
			continue
		}
		if parent, ok := state.departmentsByID[department.ParentID]; department.ParentID != "" && ok && parent.Active {
			state.children[department.ParentID] = append(state.children[department.ParentID], department.ID)
		}
	}
	for _, member := range members {
		if member.UserID <= 0 {
			continue
		}
		if department, ok := state.departmentsByID[member.DepartmentID]; ok && department.Active && !slices.Contains(state.userDepartments[member.UserID], member.DepartmentID) {
			state.userDepartments[member.UserID] = append(state.userDepartments[member.UserID], member.DepartmentID)
		}
	}
	for project, ids := range projectDepartments {
		for _, id := range ids {
			if department, ok := state.departmentsByID[id]; ok && department.Active && !slices.Contains(state.ProjectDepartments[project], id) {
				state.ProjectDepartments[project] = append(state.ProjectDepartments[project], id)
			}
		}
	}
	return state
}

// rbacReach is what a user's own departments open: themselves and their
// parents, and their sub-departments.
type rbacReach struct {
	up   map[string]bool
	down map[string]bool
}

func (s RBACState) reach(userID int64) rbacReach {
	reach := rbacReach{up: map[string]bool{}, down: map[string]bool{}}
	for _, id := range s.userDepartments[userID] {
		reach.up[id] = true
		for at := id; ; {
			department, ok := s.departmentsByID[at]
			if !ok || department.ParentID == "" || reach.up[department.ParentID] {
				break
			}
			reach.up[department.ParentID] = true
			at = department.ParentID
		}
		queue := []string{id}
		for len(queue) > 0 {
			next := queue[0]
			queue = queue[1:]
			for _, child := range s.children[next] {
				if reach.up[child] || reach.down[child] {
					continue
				}
				reach.down[child] = true
				queue = append(queue, child)
			}
		}
	}
	return reach
}

// RolesOf returns the roles granted to a user: the roles naming the user and
// the roles assigned to one of the user's departments or one of its parents.
func (s RBACState) RolesOf(userID int64) []RBACRole {
	if userID <= 0 {
		return nil
	}
	up := s.reach(userID).up
	var roles []RBACRole
	for _, role := range s.Roles {
		if slices.Contains(role.UserIDs, userID) {
			roles = append(roles, role)
			continue
		}
		for _, id := range role.DepartmentIDs {
			if up[id] {
				roles = append(roles, role)
				break
			}
		}
	}
	return roles
}

func rbacPermissionImplies(granted, permission string) bool {
	if granted == permission {
		return true
	}
	for _, entry := range RBACPermissions {
		if entry.ID == granted {
			return slices.Contains(entry.Implies, permission)
		}
	}
	return false
}

func (role RBACRole) rbacGrants(permission string) bool {
	for _, granted := range role.Permissions {
		if rbacPermissionImplies(granted, permission) {
			return true
		}
	}
	return false
}

// HasPermission reports whether one of the user's roles grants permission.
func (s RBACState) HasPermission(userID int64, permission string) bool {
	for _, role := range s.RolesOf(userID) {
		if role.rbacGrants(permission) {
			return true
		}
	}
	return false
}

// ProjectScope is the union of the data scopes of the user's roles granting
// permission. A role with the dept scope opens projects attached to the
// user's own departments and their parents; dept_and_children also opens the
// projects attached to the user's sub-departments; all opens every project.
func (s RBACState) ProjectScope(userID int64, permission string) RBACProjectScope {
	scope := RBACProjectScope{Departments: map[string]bool{}}
	includeOwn, includeChildren := false, false
	for _, role := range s.RolesOf(userID) {
		if !role.rbacGrants(permission) {
			continue
		}
		switch role.DataScope {
		case RBACScopeAll:
			scope.All = true
		case RBACScopeDept:
			includeOwn = true
		case RBACScopeDeptAndChildren:
			includeOwn, includeChildren = true, true
		}
	}
	if scope.All || !includeOwn {
		return scope
	}
	reach := s.reach(userID)
	for id := range reach.up {
		scope.Departments[id] = true
	}
	if includeChildren {
		for id := range reach.down {
			scope.Departments[id] = true
		}
	}
	return scope
}
