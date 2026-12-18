package repo

import (
	"encoding/json"
	"time"

	"agentflow/internal/domain"
)

// Organization RBAC rows. Every table is prefixed rbac_, so the feature is
// told apart from the rest of the schema and can be managed as a unit.
// Departments and members are synced read-only; roles and the bindings are
// written by administrators.

type rbacDepartmentRow struct {
	ID         string     `gorm:"column:id;primaryKey;size:128"`
	Source     string     `gorm:"column:source;size:32;not null"`
	ExternalID string     `gorm:"column:external_id;size:64;not null"`
	ParentID   string     `gorm:"column:parent_id;size:128;not null;default:''"`
	Name       string     `gorm:"column:name;size:255;not null"`
	Path       *string    `gorm:"column:path;type:text"`
	Depth      int        `gorm:"column:depth;not null;default:0"`
	SortOrder  int        `gorm:"column:sort_order;not null;default:0"`
	Active     bool       `gorm:"column:active;not null;default:true"`
	Created    *time.Time `gorm:"column:created_at"`
	Updated    *time.Time `gorm:"column:updated_at"`
}

func (rbacDepartmentRow) TableName() string { return "rbac_departments" }

// rbacDepartmentMemberRow places an external person in a department. UserID
// stays 0 until the person is matched to a platform account.
type rbacDepartmentMemberRow struct {
	DepartmentID   string     `gorm:"column:department_id;primaryKey;size:128"`
	ExternalUserID string     `gorm:"column:external_user_id;primaryKey;size:128"`
	Source         string     `gorm:"column:source;size:32;not null"`
	Name           string     `gorm:"column:name;size:128;not null;default:''"`
	UserID         int64      `gorm:"column:user_id;not null;default:0;index:idx_rbac_dept_members_user"`
	Created        *time.Time `gorm:"column:created_at"`
	Updated        *time.Time `gorm:"column:updated_at"`
}

func (rbacDepartmentMemberRow) TableName() string { return "rbac_department_members" }

// rbacExternalIdentityRow is an administrator's binding of an external
// person to a platform account. It wins over automatic matching.
type rbacExternalIdentityRow struct {
	Source         string     `gorm:"column:source;primaryKey;size:32"`
	ExternalUserID string     `gorm:"column:external_user_id;primaryKey;size:128"`
	UserID         int64      `gorm:"column:user_id;not null"`
	ExternalName   string     `gorm:"column:external_name;size:128;not null;default:''"`
	CreatedBy      int64      `gorm:"column:created_by;not null;default:0"`
	Created        *time.Time `gorm:"column:created_at"`
	Updated        *time.Time `gorm:"column:updated_at"`
}

func (rbacExternalIdentityRow) TableName() string { return "rbac_external_identities" }

type rbacRoleRow struct {
	ID            string     `gorm:"column:id;primaryKey;size:64"`
	Name          string     `gorm:"column:name;uniqueIndex:uq_rbac_roles_name;size:64"`
	Description   string     `gorm:"column:description;size:255;not null;default:''"`
	Permissions   []byte     `gorm:"column:permissions;type:json"`
	DataScope     string     `gorm:"column:data_scope;size:32;not null;default:'dept'"`
	DepartmentIDs []byte     `gorm:"column:department_ids;type:json"`
	UserIDs       []byte     `gorm:"column:user_ids;type:json"`
	CreatedBy     int64      `gorm:"column:created_by;not null;default:0"`
	Created       *time.Time `gorm:"column:created_at"`
	Updated       *time.Time `gorm:"column:updated_at"`
}

func (rbacRoleRow) TableName() string { return "rbac_roles" }

func (row rbacRoleRow) toDomain() domain.RBACRole {
	return domain.RBACRole{
		ID:            row.ID,
		Name:          row.Name,
		Description:   row.Description,
		Permissions:   rbacJSONList[string](row.Permissions),
		DataScope:     row.DataScope,
		DepartmentIDs: rbacJSONList[string](row.DepartmentIDs),
		UserIDs:       rbacJSONList[int64](row.UserIDs),
		CreatedBy:     row.CreatedBy,
		CreatedAt:     rbacTime(row.Created),
		UpdatedAt:     rbacTime(row.Updated),
	}
}

func rbacRoleRowFrom(role domain.RBACRole) rbacRoleRow {
	return rbacRoleRow{
		ID:            role.ID,
		Name:          role.Name,
		Description:   role.Description,
		Permissions:   mustJSON(rbacNonNil(role.Permissions)),
		DataScope:     role.DataScope,
		DepartmentIDs: mustJSON(rbacNonNil(role.DepartmentIDs)),
		UserIDs:       mustJSON(rbacNonNil(role.UserIDs)),
		CreatedBy:     role.CreatedBy,
		Created:       timePtr(role.CreatedAt),
		Updated:       timePtr(role.UpdatedAt),
	}
}

// rbacProjectDepartmentRow attaches a project to a department.
type rbacProjectDepartmentRow struct {
	ProjectID    string     `gorm:"column:project_id;primaryKey;size:64"`
	DepartmentID string     `gorm:"column:department_id;primaryKey;size:128"`
	CreatedBy    int64      `gorm:"column:created_by;not null;default:0"`
	Created      *time.Time `gorm:"column:created_at"`
}

func (rbacProjectDepartmentRow) TableName() string { return "rbac_project_departments" }

// rbacSyncSourceRow is the single organization sync source. The app secret is
// sealed with the credential keyring and never leaves the process.
type rbacSyncSourceRow struct {
	ID                 string     `gorm:"column:id;primaryKey;size:32"`
	Kind               string     `gorm:"column:kind;size:32;not null"`
	AppKey             string     `gorm:"column:app_key;size:128;not null;default:''"`
	AppSecret          *string    `gorm:"column:app_secret;type:text"`
	RootDepartmentID   string     `gorm:"column:root_department_id;size:64;not null;default:'1'"`
	MatchBy            string     `gorm:"column:match_by;size:32;not null;default:'login_name'"`
	IntervalMinutes    int        `gorm:"column:interval_minutes;not null;default:60"`
	LeaseUntil         *time.Time `gorm:"column:lease_until"`
	LeaseBy            string     `gorm:"column:lease_by;size:128;not null;default:''"`
	LastSyncStartedAt  *time.Time `gorm:"column:last_sync_started_at"`
	LastSyncFinishedAt *time.Time `gorm:"column:last_sync_finished_at"`
	LastSyncStatus     string     `gorm:"column:last_sync_status;size:16;not null;default:''"`
	LastSyncError      *string    `gorm:"column:last_sync_error;type:text"`
	LastSyncCounts     []byte     `gorm:"column:last_sync_counts;type:json"`
	Created            *time.Time `gorm:"column:created_at"`
	Updated            *time.Time `gorm:"column:updated_at"`
}

func (rbacSyncSourceRow) TableName() string { return "rbac_sync_sources" }

// rbacMetaRow is the single row holding the revision counter. Every write to
// an rbac_ table bumps it in the same transaction; each process compares it to
// decide whether its in-memory snapshot is stale.
type rbacMetaRow struct {
	ID       int64      `gorm:"column:id;primaryKey"`
	Revision int64      `gorm:"column:revision;not null;default:0"`
	Updated  *time.Time `gorm:"column:updated_at"`
}

func (rbacMetaRow) TableName() string { return "rbac_meta" }

func stringPtr(value string) *string { return &value }

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func rbacTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

func rbacJSONList[T any](raw []byte) []T {
	if len(raw) == 0 {
		return nil
	}
	var out []T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// rbacNonNil keeps a nil slice from being stored as the JSON literal null.
func rbacNonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func (row rbacDepartmentRow) toDomain() domain.RBACDepartment {
	return domain.RBACDepartment{
		ID:         row.ID,
		Source:     row.Source,
		ExternalID: row.ExternalID,
		ParentID:   row.ParentID,
		Name:       row.Name,
		Path:       stringValue(row.Path),
		Depth:      row.Depth,
		SortOrder:  row.SortOrder,
		Active:     row.Active,
	}
}

func rbacDepartmentRowFrom(department domain.RBACDepartment) rbacDepartmentRow {
	return rbacDepartmentRow{
		ID:         department.ID,
		Source:     department.Source,
		ExternalID: department.ExternalID,
		ParentID:   department.ParentID,
		Name:       department.Name,
		Path:       stringPtr(department.Path),
		Depth:      department.Depth,
		SortOrder:  department.SortOrder,
		Active:     department.Active,
	}
}
