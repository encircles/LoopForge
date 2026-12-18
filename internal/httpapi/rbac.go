package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/rbac"
	"agentflow/internal/repo"

	"github.com/gin-gonic/gin"
)

// rbacHandlers serves the organization RBAC management API under /api/rbac.
// Every endpoint is for platform administrators.
type rbacHandlers struct {
	*deps
	sync *rbac.Syncer
}

const (
	rbacCodeDisabled      = "rbac_disabled"
	rbacCodeSourceMissing = "rbac_source_missing"
	rbacCodeSyncRunning   = "rbac_sync_running"

	rbacAdminOnly   = "只有平台管理员可以管理组织与权限"
	rbacDisabled    = "组织与权限未启用：请设置 AGENTFLOW_RBAC_ENABLED=true 后重启服务"
	rbacNoKeyring   = "平台未配置凭据加密密钥，暂时无法保存 Secret，请联系管理员"
	rbacUnavailable = "组织权限数据暂时不可用，请稍后重试"
)

// requireRBACAdmin admits platform administrators. A handler that needs the
// feature answers 404 while it is switched off.
func (h *rbacHandlers) requireRBACAdmin(c *gin.Context, requireEnabled bool) bool {
	if !h.isPlatformAdmin(c.Request) {
		c.JSON(http.StatusForbidden, gin.H{"error": rbacAdminOnly})
		return false
	}
	if requireEnabled && !repo.RBACEnabled() {
		c.JSON(http.StatusNotFound, gin.H{"error": rbacDisabled, "code": rbacCodeDisabled})
		return false
	}
	return true
}

type rbacStateView struct {
	Enabled      bool            `json:"enabled"`
	AuthRequired bool            `json:"authRequired"`
	Revision     int64           `json:"revision"`
	Source       *rbacSourceView `json:"source"`
	Counts       *rbacCountsView `json:"counts"`
}

// rbacSourceView is the sync source as administrators see it: never the
// secret, and only the last characters of the AppKey.
type rbacSourceView struct {
	Kind                string                `json:"kind"`
	Configured          bool                  `json:"configured"`
	AppKeyHint          string                `json:"appKeyHint"`
	AppSecretConfigured bool                  `json:"appSecretConfigured"`
	RootDepartmentID    string                `json:"rootDepartmentId"`
	MatchBy             string                `json:"matchBy"`
	IntervalMinutes     int                   `json:"intervalMinutes"`
	Status              string                `json:"status"`
	LeaseUntil          *time.Time            `json:"leaseUntil,omitempty"`
	LastStartedAt       *time.Time            `json:"lastStartedAt,omitempty"`
	LastFinishedAt      *time.Time            `json:"lastFinishedAt,omitempty"`
	LastError           string                `json:"lastError,omitempty"`
	LastCounts          domain.RBACSyncCounts `json:"lastCounts"`
	UpdatedAt           time.Time             `json:"updatedAt,omitzero"`
}

type rbacCountsView struct {
	ActiveDepartments   int `json:"activeDepartments"`
	InactiveDepartments int `json:"inactiveDepartments"`
	Roles               int `json:"roles"`
	BoundProjects       int `json:"boundProjects"`
}

// rbacDepartmentView is one department of the organization listing.
type rbacDepartmentView struct {
	ID          string `json:"id"`
	ParentID    string `json:"parentId,omitempty"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Depth       int    `json:"depth"`
	SortOrder   int    `json:"sortOrder"`
	Active      bool   `json:"active"`
	MemberCount int    `json:"memberCount"`
}

func rbacSourceViewOf(src domain.RBACSyncSource) rbacSourceView {
	// 末 4 个字符而不是字节：AppKey 可能含多字节字符，按字节切会撕开 UTF-8。
	hint := []rune(src.AppKey)
	if len(hint) > 4 {
		hint = hint[len(hint)-4:]
	}
	return rbacSourceView{
		Kind:                src.Kind,
		Configured:          src.Configured(),
		AppKeyHint:          string(hint),
		AppSecretConfigured: src.AppSecretConfigured,
		RootDepartmentID:    src.RootDepartmentID,
		MatchBy:             src.MatchBy,
		IntervalMinutes:     src.IntervalMinutes,
		Status:              src.Status,
		LeaseUntil:          src.LeaseUntil,
		LastStartedAt:       src.LastStartedAt,
		LastFinishedAt:      src.LastFinishedAt,
		LastError:           src.LastError,
		LastCounts:          src.LastCounts,
		UpdatedAt:           src.UpdatedAt,
	}
}

func (h *rbacHandlers) stateView() rbacStateView {
	view := rbacStateView{Enabled: repo.RBACEnabled(), AuthRequired: authRequired()}
	if !view.Enabled {
		return view
	}
	if src, err := h.repo.SyncSource(); err == nil {
		source := rbacSourceViewOf(src)
		view.Source = &source
	}
	if snapshot, ok := h.repo.Snapshot(); ok {
		view.Revision = snapshot.Revision
		counts := rbacCountsView{Roles: len(snapshot.Roles), BoundProjects: len(snapshot.ProjectDepartments)}
		for _, department := range snapshot.Departments {
			if department.Active {
				counts.ActiveDepartments++
			} else {
				counts.InactiveDepartments++
			}
		}
		view.Counts = &counts
	}
	return view
}

// state tells whether the feature is on and how it is configured. It is the
// one endpoint that also answers while the feature is off, so the page can
// explain what to do.
// 路由: g.GET("/api/rbac/state", api.rbac.state)
func (h *rbacHandlers) state(c *gin.Context) {
	if !h.requireRBACAdmin(c, false) {
		return
	}
	c.JSON(http.StatusOK, h.stateView())
}

// saveSource stores the DingTalk app and the sync settings. An empty
// appSecret keeps the sealed one.
// 路由: g.PUT("/api/rbac/source", api.rbac.saveSource)
func (h *rbacHandlers) saveSource(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	var body struct {
		AppKey           string `json:"appKey"`
		AppSecret        string `json:"appSecret"`
		RootDepartmentID string `json:"rootDepartmentId"`
		MatchBy          string `json:"matchBy"`
		// A pointer, so "not sent" and "0" (manual only) stay apart.
		IntervalMinutes *int `json:"intervalMinutes"`
	}
	if !decode(c, &body) {
		return
	}
	src := domain.RBACSyncSource{
		Kind:             domain.RBACSourceDingTalk,
		AppKey:           body.AppKey,
		RootDepartmentID: body.RootDepartmentID,
		MatchBy:          body.MatchBy,
	}
	if body.IntervalMinutes != nil {
		src.IntervalMinutes = *body.IntervalMinutes
	} else {
		current, err := h.repo.SyncSource()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		// 不传间隔时沿用已存的值；没有已存值才落到默认的每小时。
		src.IntervalMinutes = current.IntervalMinutes
		if current.AppKey == "" && current.Status == "" {
			src.IntervalMinutes = 60
		}
	}
	if _, err := h.repo.SaveSyncSource(src, body.AppSecret); err != nil {
		status, view := http.StatusBadRequest, gin.H{"error": err.Error()}
		if errors.Is(err, repo.ErrCredentialKeyMissing) {
			status, view = http.StatusServiceUnavailable, gin.H{"error": rbacNoKeyring, "code": "credential_key_missing"}
		}
		c.JSON(status, view)
		return
	}
	c.JSON(http.StatusOK, h.stateView())
}

// syncNow starts a sync in the background. The lease is taken before the
// response, so a sync that is already running is reported here.
// 路由: g.POST("/api/rbac/sync", api.rbac.syncNow)
func (h *rbacHandlers) syncNow(c *gin.Context) {
	if !h.requireRBACAdmin(c, true) {
		return
	}
	err := h.sync.Trigger(c.Request.Context())
	switch {
	case err == nil:
		c.JSON(http.StatusAccepted, gin.H{"status": domain.RBACSyncStatusRunning})
	case errors.Is(err, repo.ErrRBACSourceMissing):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "code": rbacCodeSourceMissing})
	case errors.Is(err, repo.ErrRBACSyncLeaseHeld):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "code": rbacCodeSyncRunning})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

// startSyncLoop runs the automatic sync until the server shuts down.
func (h *rbacHandlers) startSyncLoop(ctx context.Context) {
	if h.sync != nil {
		go h.sync.Run(ctx)
	}
}
