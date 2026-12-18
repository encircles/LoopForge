package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"agentflow/internal/domain"
	"agentflow/internal/repo"

	"github.com/gin-gonic/gin"
)

// rbacRoleView is a role with the accounts and departments it is assigned to,
// named so the page needs no further lookups.
type rbacRoleView struct {
	domain.RBACRole
	Users       []rbacUserView       `json:"users"`
	Departments []rbacDepartmentView `json:"departments"`
}

type rbacUserView struct {
	ID          int64  `json:"id"`
	LoginName   string `json:"loginName"`
	ChineseName string `json:"chineseName"`
}

// rbacRoleRequest is how the page sends a role: members are named by login.
type rbacRoleRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Permissions   []string `json:"permissions"`
	DataScope     string   `json:"dataScope"`
	DepartmentIDs []string `json:"departmentIds"`
	UserLogins    []string `json:"userLogins"`
}

// rbacProjectView is a project with the departments it is attached to.
type rbacProjectView struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
	// Color is the project's display color; the page tints the project
	// avatar with it.
	Color       string               `json:"color,omitempty"`
	Open        bool                 `json:"open"`
	MemberCount int                  `json:"memberCount"`
	Departments []rbacDepartmentView `json:"departments"`
}

const (
	rbacUserUnknown = "用户不存在："
)

// knownDepartments indexes the departments of the last sync by id, inactive
// ones included so an administrator can see what needs fixing.
func (h *rbacHandlers) knownDepartments() map[string]rbacDepartmentView {
	known := map[string]rbacDepartmentView{}
	snapshot, ok := h.repo.Snapshot()
	if !ok {
		return known
	}
	for _, department := range snapshot.Departments {
		known[department.ID] = rbacDepartmentView{
			ID: department.ID, ParentID: department.ParentID, Name: department.Name, Path: department.Path,
			Depth: department.Depth, SortOrder: department.SortOrder, Active: department.Active,
		}
	}
	return known
}

func (h *rbacHandlers) roleView(role domain.RBACRole, departments map[string]rbacDepartmentView) rbacRoleView {
	view := rbacRoleView{RBACRole: role, Users: []rbacUserView{}, Departments: []rbacDepartmentView{}}
	for _, id := range role.UserIDs {
		if user, found := h.repo.User(id); found {
			user = domain.PublicUser(user)
			view.Users = append(view.Users, rbacUserView{ID: user.ID, LoginName: user.LoginName, ChineseName: user.ChineseName})
		}
	}
	for _, id := range role.DepartmentIDs {
		if department, found := departments[id]; found {
			view.Departments = append(view.Departments, department)
		}
	}
	return view
}

func rbacRoleErrorStatus(err error) int {
	switch {
	case errors.Is(err, repo.ErrRBACRoleNameTaken):
		return http.StatusConflict
	case errors.Is(err, repo.ErrRBACRoleNotFound):
		return http.StatusNotFound
	default:
		return http.StatusBadRequest
	}
}

// roles lists roles, or creates one.
// 路由: g.GET("/api/rbac/roles", api.rbac.roles)
// 路由: g.POST("/api/rbac/roles", api.rbac.roles)
func (h *rbacHandlers) roles(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	if c.Request.Method == http.MethodGet {
		roles, err := h.repo.Roles()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		departments := h.knownDepartments()
		out := make([]rbacRoleView, 0, len(roles))
		for _, role := range roles {
			out = append(out, h.roleView(role, departments))
		}
		c.JSON(http.StatusOK, out)
		return
	}
	var body rbacRoleRequest
	if !decode(c, &body) {
		return
	}
	saved, err := h.saveRole(c, "", body)
	if err != nil {
		c.JSON(rbacRoleErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, h.roleView(saved, h.knownDepartments()))
}

// role replaces or deletes the role with the given id.
// 路由: g.PUT("/api/rbac/roles/:id", api.rbac.role)
// 路由: g.DELETE("/api/rbac/roles/:id", api.rbac.role)
func (h *rbacHandlers) role(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	if c.Request.Method == http.MethodDelete {
		if err := h.repo.DeleteRole(id); err != nil {
			c.JSON(rbacRoleErrorStatus(err), gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}
	var body rbacRoleRequest
	if !decode(c, &body) {
		return
	}
	saved, err := h.saveRole(c, id, body)
	if err != nil {
		c.JSON(rbacRoleErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, h.roleView(saved, h.knownDepartments()))
}

func (h *rbacHandlers) saveRole(c *gin.Context, id string, body rbacRoleRequest) (domain.RBACRole, error) {
	role := domain.RBACRole{
		ID:            id,
		Name:          body.Name,
		Description:   body.Description,
		Permissions:   body.Permissions,
		DataScope:     body.DataScope,
		DepartmentIDs: body.DepartmentIDs,
	}
	for _, login := range body.UserLogins {
		login = strings.TrimSpace(login)
		if login == "" {
			continue
		}
		user, found := h.repo.UserByLoginName(login)
		if !found {
			return domain.RBACRole{}, errors.New(rbacUserUnknown + login)
		}
		role.UserIDs = append(role.UserIDs, user.ID)
	}
	var actor int64
	if user, ok := h.requestUser(c.Request, true); ok && user != nil {
		actor = user.ID
	}
	return h.repo.SaveRole(role, actor)
}

// projects lists the projects that are not deleted, with the departments
// each is attached to.
// 路由: g.GET("/api/rbac/projects", api.rbac.projects)
func (h *rbacHandlers) projects(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	departments, bindings := h.knownDepartments(), map[string][]string{}
	if snapshot, ok := h.repo.Snapshot(); ok {
		bindings = snapshot.ProjectDepartments
	}
	out := []rbacProjectView{}
	for _, project := range h.repo.Projects() {
		if project.ArchivedAt != nil {
			continue
		}
		view := rbacProjectView{
			ID: project.ID, Key: project.Key, Name: project.Name, Color: project.Color,
			// A project with neither an owner nor members is open to everyone.
			Open:        project.OwnerID == 0 && len(project.Members) == 0,
			MemberCount: len(project.Members),
			Departments: []rbacDepartmentView{},
		}
		if project.OwnerID > 0 {
			view.MemberCount++
		}
		for _, id := range bindings[project.ID] {
			if department, found := departments[id]; found {
				view.Departments = append(view.Departments, department)
			}
		}
		out = append(out, view)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	c.JSON(http.StatusOK, out)
}

// projectDepartments replaces the departments a project is attached to.
// 路由: g.PUT("/api/rbac/projects/:id/departments", api.rbac.projectDepartments)
func (h *rbacHandlers) projectDepartments(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	project, found := h.repo.Project(id)
	if !found || project.ArchivedAt != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "项目不存在"})
		return
	}
	var body struct {
		DepartmentIDs []string `json:"departmentIds"`
	}
	if !decode(c, &body) {
		return
	}
	var actor int64
	if user, ok := h.requestUser(c.Request, true); ok && user != nil {
		actor = user.ID
	}
	if err := h.repo.SetProjectDepartments(id, body.DepartmentIDs, actor); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
