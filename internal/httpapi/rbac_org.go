package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/repo"

	"github.com/gin-gonic/gin"
)

// org lists the departments of the last sync, inactive ones included, each
// with the number of its matched members.
// 路由: g.GET("/api/rbac/org", api.rbac.org)
func (h *rbacHandlers) org(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	snapshot, ok := h.repo.Snapshot()
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": rbacUnavailable})
		return
	}
	counts := h.repo.DepartmentMemberCounts()
	departments := make([]rbacDepartmentView, 0, len(snapshot.Departments))
	for _, department := range snapshot.Departments {
		departments = append(departments, rbacDepartmentView{
			ID:          department.ID,
			ParentID:    department.ParentID,
			Name:        department.Name,
			Path:        department.Path,
			Depth:       department.Depth,
			SortOrder:   department.SortOrder,
			Active:      department.Active,
			MemberCount: counts[department.ID],
		})
	}
	sort.SliceStable(departments, func(i, j int) bool {
		if departments[i].Path != departments[j].Path {
			return departments[i].Path < departments[j].Path
		}
		return departments[i].Name < departments[j].Name
	})
	c.JSON(http.StatusOK, gin.H{"departments": departments})
}

// rbacUnmatchedView is one unmatched external person with the departments
// they belong to.
type rbacUnmatchedView struct {
	ExternalUserID string               `json:"externalUserId"`
	Name           string               `json:"name"`
	Departments    []rbacDepartmentView `json:"departments"`
}

// unmatched lists the synced people no platform account matches yet.
// 路由: g.GET("/api/rbac/org/unmatched", api.rbac.unmatched)
func (h *rbacHandlers) unmatched(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	items, total, err := h.repo.UnmatchedMembers(strings.TrimSpace(c.Query("query")), offset, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	known := map[string]rbacDepartmentView{}
	if snapshot, ok := h.repo.Snapshot(); ok {
		for _, department := range snapshot.Departments {
			known[department.ID] = rbacDepartmentView{
				ID: department.ID, ParentID: department.ParentID, Name: department.Name, Path: department.Path,
				Depth: department.Depth, SortOrder: department.SortOrder, Active: department.Active,
			}
		}
	}
	out := make([]rbacUnmatchedView, 0, len(items))
	for _, item := range items {
		view := rbacUnmatchedView{ExternalUserID: item.ExternalUserID, Name: item.Name, Departments: []rbacDepartmentView{}}
		for _, id := range item.DepartmentIDs {
			if department, ok := known[id]; ok {
				view.Departments = append(view.Departments, department)
			}
		}
		out = append(out, view)
	}
	c.JSON(http.StatusOK, gin.H{"items": out, "total": total})
}

// identities binds an external person to a platform account by hand, or
// removes that binding.
// 路由: g.POST("/api/rbac/org/identities", api.rbac.identities)
// 路由: g.DELETE("/api/rbac/org/identities/:source/:externalUserId", api.rbac.identities)
func (h *rbacHandlers) identities(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	user, ok := h.requestUser(c.Request, true)
	if !ok || user.ID <= 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "请先登录"})
		return
	}
	now := time.Now().UTC()
	var err error
	if c.Request.Method == http.MethodDelete {
		source, external := strings.TrimSpace(c.Param("source")), strings.TrimSpace(c.Param("externalUserId"))
		var src domain.RBACSyncSource
		if src, err = h.repo.SyncSource(); err == nil {
			err = h.repo.UnbindIdentity(source, external, src.MatchBy, h.repo.UserIdentityRefs(), now)
		}
	} else {
		var body struct {
			ExternalUserID string `json:"externalUserId"`
			LoginName      string `json:"loginName"`
		}
		if !decode(c, &body) {
			return
		}
		account, found := h.repo.UserByLoginName(strings.TrimSpace(body.LoginName))
		if !found {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在：" + strings.TrimSpace(body.LoginName)})
			return
		}
		err = h.repo.BindIdentity(repo.RBACSyncSourceID, strings.TrimSpace(body.ExternalUserID), account.ID, user.ID, now)
	}
	switch {
	case err == nil:
		c.JSON(http.StatusOK, gin.H{"ok": true})
	case errors.Is(err, repo.ErrRBACIdentityUnknown):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}
