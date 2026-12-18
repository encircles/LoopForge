package repo

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"agentflow/internal/domain"

	"gorm.io/gorm"
)

var (
	ErrRBACRoleNotFound       = errors.New("角色不存在")
	ErrRBACRoleNameTaken      = errors.New("角色名称已存在")
	ErrRBACDepartmentInactive = errors.New("部门不存在或已停用")
)

// Roles lists every role, by name.
func (r *RbacRepo) Roles() ([]domain.RBACRole, error) {
	var rows []rbacRoleRow
	if err := r.DB.Order("name").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]domain.RBACRole, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.toDomain())
	}
	// Sort here so the order does not depend on the database collation.
	slices.SortFunc(out, func(a, b domain.RBACRole) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

// SaveRole creates a role (ID empty) or replaces the role with that ID. The
// name is unique ignoring case, and the role can only be assigned to
// departments that are in the organization right now.
func (r *RbacRepo) SaveRole(role domain.RBACRole, actor int64) (domain.RBACRole, error) {
	role, err := role.Validate()
	if err != nil {
		return domain.RBACRole{}, err
	}
	role.ID = strings.TrimSpace(role.ID)
	var saved rbacRoleRow
	err = r.DB.Transaction(func(tx *gorm.DB) error {
		if err := rbacDepartmentsActive(tx, role.DepartmentIDs); err != nil {
			return err
		}
		var named []rbacRoleRow
		if err := tx.Where("LOWER(name) = ?", strings.ToLower(role.Name)).Find(&named).Error; err != nil {
			return err
		}
		for _, row := range named {
			if row.ID != role.ID {
				return ErrRBACRoleNameTaken
			}
		}
		now := time.Now().UTC()
		saved = rbacRoleRowFrom(role)
		saved.Updated = timePtr(now)
		if role.ID == "" {
			saved.ID, saved.CreatedBy, saved.Created = rbacNewRoleID(), actor, timePtr(now)
			return tx.Create(&saved).Error
		}
		var old rbacRoleRow
		if err := tx.Where("id = ?", role.ID).Take(&old).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrRBACRoleNotFound
			}
			return err
		}
		// The author and creation time belong to the role, not to the edit.
		saved.CreatedBy, saved.Created = old.CreatedBy, old.Created
		return tx.Save(&saved).Error
	})
	if err != nil {
		return domain.RBACRole{}, err
	}
	if err := r.afterWrite(err); err != nil {
		return domain.RBACRole{}, err
	}
	return saved.toDomain(), nil
}

// DeleteRole removes a role; its grants end with it.
func (r *RbacRepo) DeleteRole(id string) error {
	id = strings.TrimSpace(id)
	err := r.DB.Transaction(func(tx *gorm.DB) error {
		removed := tx.Where("id = ?", id).Delete(&rbacRoleRow{})
		if removed.Error != nil {
			return removed.Error
		}
		if removed.RowsAffected == 0 {
			return ErrRBACRoleNotFound
		}
		return r.bumpRevision(tx, time.Now().UTC())
	})
	return r.afterWrite(err)
}

// SetProjectDepartments replaces the departments a project is attached to.
// The project itself is validated by the caller, which owns projects.
func (r *RbacRepo) SetProjectDepartments(projectID string, departmentIDs []string, actor int64) error {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return errors.New("项目标识不能为空")
	}
	departmentIDs = rbacUniqueStrings(departmentIDs)
	slices.Sort(departmentIDs)
	err := r.DB.Transaction(func(tx *gorm.DB) error {
		if err := rbacDepartmentsActive(tx, departmentIDs); err != nil {
			return err
		}
		if err := tx.Where("project_id = ?", projectID).Delete(&rbacProjectDepartmentRow{}).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		rows := make([]rbacProjectDepartmentRow, 0, len(departmentIDs))
		for _, departmentID := range departmentIDs {
			rows = append(rows, rbacProjectDepartmentRow{ProjectID: projectID, DepartmentID: departmentID, CreatedBy: actor, Created: timePtr(now)})
		}
		if len(rows) > 0 {
			if err := tx.Create(&rows).Error; err != nil {
				return err
			}
		}
		return r.bumpRevision(tx, now)
	})
	return r.afterWrite(err)
}

// afterWrite drops this process's cached snapshot once a write committed, so
// the next read reloads it.
func (r *RbacRepo) afterWrite(err error) error {
	if err != nil {
		return err
	}
	r.invalidate()
	return nil
}

// rbacDepartmentsActive reports whether every id is a department that is in
// the organization right now.
func rbacDepartmentsActive(tx *gorm.DB, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	var active []string
	if err := tx.Model(&rbacDepartmentRow{}).Where("active = ? AND id IN ?", true, ids).Pluck("id", &active).Error; err != nil {
		return err
	}
	if len(active) != len(ids) {
		return ErrRBACDepartmentInactive
	}
	return nil
}

func rbacUniqueStrings(values []string) []string {
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

// rbacNewRoleID returns "role-" followed by 16 random hex digits.
func rbacNewRoleID() string {
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	return "role-" + hex.EncodeToString(raw)
}
