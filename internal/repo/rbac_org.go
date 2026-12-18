package repo

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"agentflow/internal/domain"

	"gorm.io/gorm"
)

var (
	// ErrRBACEmptySync is returned when a sync fetched no members while the
	// organization is stored; nothing is applied in that case.
	ErrRBACEmptySync = errors.New("同步结果为空，已保留现有组织数据")
	// ErrRBACIdentityUnknown is returned when an external person does not
	// exist in the synced organization.
	ErrRBACIdentityUnknown = errors.New("外部人员不存在")
)

const (
	rbacMemberBatch          = 500
	rbacUnmatchedDefaultPage = 50
	rbacUnmatchedMaxPage     = 200
)

// ApplyOrgSnapshot replaces the stored organization of snapshot.Source with
// the fetched one and matches every member to a platform account. The whole
// apply is one transaction: a failure leaves the stored organization as it
// was. Departments missing from the snapshot are kept but marked inactive, so
// roles and project bindings survive a reorganization.
func (r *RbacRepo) ApplyOrgSnapshot(snapshot domain.RBACOrgSnapshot, matchBy string, users []domain.UserIdentityRef, now time.Time) (domain.RBACSyncCounts, error) {
	var counts domain.RBACSyncCounts
	source := strings.TrimSpace(snapshot.Source)
	if source == "" {
		return counts, errors.New("组织快照缺少来源")
	}
	err := r.DB.Transaction(func(tx *gorm.DB) error {
		var stored int64
		if err := tx.Model(&rbacDepartmentMemberRow{}).Where("source = ?", source).Count(&stored).Error; err != nil {
			return err
		}
		if len(snapshot.Members) == 0 && stored > 0 {
			return ErrRBACEmptySync
		}

		// A manual binding wins over automatic matching; one whose account is
		// gone is ignored.
		var bindingRows []rbacExternalIdentityRow
		if err := tx.Where("source = ?", source).Find(&bindingRows).Error; err != nil {
			return err
		}
		known := make(map[int64]bool, len(users))
		for _, user := range users {
			known[user.UserID] = true
		}
		bound := make(map[string]int64, len(bindingRows))
		for _, row := range bindingRows {
			if known[row.UserID] {
				bound[row.ExternalUserID] = row.UserID
			}
		}
		byLogin, byStaff := rbacUserIndexes(users)

		inSnapshot := make(map[string]bool, len(snapshot.Departments))
		for _, department := range snapshot.Departments {
			inSnapshot[strings.TrimSpace(department.ID)] = true
		}
		var existingRows []rbacDepartmentRow
		if err := tx.Where("source = ?", source).Find(&existingRows).Error; err != nil {
			return err
		}
		existing := make(map[string]rbacDepartmentRow, len(existingRows))
		for _, row := range existingRows {
			existing[row.ID] = row
		}
		for i := range snapshot.Departments {
			department := &snapshot.Departments[i]
			department.ID, department.Name = strings.TrimSpace(department.ID), strings.TrimSpace(department.Name)
			if department.ID == "" {
				return errors.New("组织快照里有缺少标识的部门")
			}
			// A parent outside the snapshot makes the department a root.
			if department.ParentID != "" && !inSnapshot[department.ParentID] {
				department.ParentID = ""
			}
			row := rbacDepartmentRowFrom(*department)
			row.Source, row.Active = source, true
			old, found := existing[department.ID]
			switch {
			case !found:
				row.Created, row.Updated = timePtr(now), timePtr(now)
				if err := tx.Create(&row).Error; err != nil {
					return err
				}
			case rbacDepartmentChanged(old, row):
				row.Created = old.Created
				if err := tx.Model(&rbacDepartmentRow{}).Where("id = ?", row.ID).Updates(map[string]any{
					"parent_id": row.ParentID, "name": row.Name, "path": row.Path, "depth": row.Depth,
					"sort_order": row.SortOrder, "active": true, "updated_at": timePtr(now),
				}).Error; err != nil {
					return err
				}
			}
			delete(existing, department.ID)
		}
		counts.Departments = len(snapshot.Departments)
		for _, old := range existing {
			if !old.Active {
				continue
			}
			if err := tx.Model(&rbacDepartmentRow{}).Where("id = ?", old.ID).Updates(map[string]any{"active": false, "updated_at": timePtr(now)}).Error; err != nil {
				return err
			}
		}

		var storedMembers []rbacDepartmentMemberRow
		if err := tx.Select("department_id", "external_user_id", "name", "user_id").Where("source = ?", source).Find(&storedMembers).Error; err != nil {
			return err
		}
		storedByDepartment := make(map[string]map[string]rbacDepartmentMemberRow)
		for _, row := range storedMembers {
			people := storedByDepartment[row.DepartmentID]
			if people == nil {
				people = map[string]rbacDepartmentMemberRow{}
				storedByDepartment[row.DepartmentID] = people
			}
			people[row.ExternalUserID] = row
		}
		desiredByDepartment := map[string][]rbacDepartmentMemberRow{}
		for _, member := range snapshot.Members {
			external := strings.TrimSpace(member.ExternalUserID)
			if !inSnapshot[member.DepartmentID] {
				return errRBACUnknownDepartment(member.DepartmentID)
			}
			if external == "" {
				continue
			}
			rows := desiredByDepartment[member.DepartmentID]
			if rbacMemberListed(rows, external) {
				continue
			}
			counts.Members++
			userID := r.resolveRBACUser(external, bound, byLogin, byStaff, matchBy)
			if userID > 0 {
				counts.Matched++
			} else {
				counts.Unmatched++
			}
			desiredByDepartment[member.DepartmentID] = append(rows, rbacDepartmentMemberRow{
				DepartmentID: member.DepartmentID, ExternalUserID: external, Source: source, Name: member.Name, UserID: userID,
			})
		}
		// Members are compared per department and only rewritten where the
		// people, their names or their matched accounts differ. Departments
		// that are stored but absent from the snapshot lose their members.
		for departmentID, people := range storedByDepartment {
			rows := desiredByDepartment[departmentID]
			if rbacMembersEqual(people, rows) {
				continue
			}
			if err := tx.Where("department_id = ?", departmentID).Delete(&rbacDepartmentMemberRow{}).Error; err != nil {
				return err
			}
			if err := rbacInsertMembers(tx, rows, now); err != nil {
				return err
			}
		}
		// Departments that appear in this snapshot for the first time have no
		// stored rows to compare against.
		for departmentID, rows := range desiredByDepartment {
			if _, stored := storedByDepartment[departmentID]; stored {
				continue
			}
			if err := rbacInsertMembers(tx, rows, now); err != nil {
				return err
			}
		}
		return r.bumpRevision(tx, now)
	})
	if err != nil {
		return domain.RBACSyncCounts{}, err
	}
	r.invalidate()
	return counts, nil
}

// rbacInsertMembers writes one department's member rows in batches.
func rbacInsertMembers(tx *gorm.DB, rows []rbacDepartmentMemberRow, now time.Time) error {
	if len(rows) == 0 {
		return nil
	}
	for i := range rows {
		rows[i].Created, rows[i].Updated = timePtr(now), timePtr(now)
	}
	return tx.CreateInBatches(rows, rbacMemberBatch).Error
}

func errRBACUnknownDepartment(departmentID string) error {
	return errors.New("组织快照里的成员属于快照外的部门 " + departmentID)
}

func rbacDepartmentChanged(old, next rbacDepartmentRow) bool {
	return old.Name != next.Name || old.ParentID != next.ParentID || stringValue(old.Path) != stringValue(next.Path) ||
		old.Depth != next.Depth || old.SortOrder != next.SortOrder || !old.Active
}

func rbacMemberListed(rows []rbacDepartmentMemberRow, external string) bool {
	for _, row := range rows {
		if row.ExternalUserID == external {
			return true
		}
	}
	return false
}

func rbacMembersEqual(stored map[string]rbacDepartmentMemberRow, desired []rbacDepartmentMemberRow) bool {
	if len(stored) != len(desired) {
		return false
	}
	for _, row := range desired {
		old, ok := stored[row.ExternalUserID]
		if !ok || old.Name != row.Name || old.UserID != row.UserID {
			return false
		}
	}
	return true
}

// rbacUserIndexes maps lowercase logins and decimal staff ids to account ids.
// A value shared by two accounts matches nobody.
func rbacUserIndexes(users []domain.UserIdentityRef) (byLogin, byStaff map[string]int64) {
	byLogin, byStaff = map[string]int64{}, map[string]int64{}
	ambiguousLogin, ambiguousStaff := map[string]bool{}, map[string]bool{}
	for _, user := range users {
		if user.UserID <= 0 {
			continue
		}
		login := strings.ToLower(strings.TrimSpace(user.LoginName))
		if login != "" {
			if _, taken := byLogin[login]; taken {
				ambiguousLogin[login] = true
			} else {
				byLogin[login] = user.UserID
			}
		}
		if user.StaffID > 0 {
			staff := strconv.Itoa(user.StaffID)
			if _, taken := byStaff[staff]; taken {
				ambiguousStaff[staff] = true
			} else {
				byStaff[staff] = user.UserID
			}
		}
	}
	for login := range ambiguousLogin {
		delete(byLogin, login)
	}
	for staff := range ambiguousStaff {
		delete(byStaff, staff)
	}
	return byLogin, byStaff
}

// resolveRBACUser finds the account of an external person: a manual binding
// first, then the automatic match; 0 when there is none.
func (r *RbacRepo) resolveRBACUser(externalUserID string, bound map[string]int64, byLogin, byStaff map[string]int64, matchBy string) int64 {
	if userID, ok := bound[externalUserID]; ok {
		return userID
	}
	externalUserID = strings.TrimSpace(externalUserID)
	if matchBy == domain.RBACMatchByStaffID {
		return byStaff[externalUserID]
	}
	return byLogin[strings.ToLower(externalUserID)]
}

// UnmatchedMembers lists the external people no account matches yet, in
// department then external id order, merged per person.
func (r *RbacRepo) UnmatchedMembers(query string, offset, limit int) ([]domain.RBACUnmatchedMember, int, error) {
	if limit < 1 {
		limit = 50
	}
	if limit > rbacUnmatchedMaxPage {
		limit = rbacUnmatchedMaxPage
	}
	if offset < 0 {
		offset = 0
	}
	var rows []rbacDepartmentMemberRow
	if err := r.DB.Select("department_id", "external_user_id", "name").Where("user_id = 0").
		Order("department_id, external_user_id").Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	people := map[string]*domain.RBACUnmatchedMember{}
	var order []string
	for _, row := range rows {
		person, ok := people[row.ExternalUserID]
		if !ok {
			person = &domain.RBACUnmatchedMember{ExternalUserID: row.ExternalUserID, Name: row.Name}
			people[row.ExternalUserID] = person
			order = append(order, row.ExternalUserID)
		}
		person.DepartmentIDs = append(person.DepartmentIDs, row.DepartmentID)
	}
	query = strings.ToLower(strings.TrimSpace(query))
	matched := make([]domain.RBACUnmatchedMember, 0, len(order))
	for _, external := range order {
		person := people[external]
		if query != "" && !strings.Contains(strings.ToLower(person.Name+" "+external), query) {
			continue
		}
		matched = append(matched, *person)
	}
	total := len(matched)
	if offset >= total {
		return []domain.RBACUnmatchedMember{}, total, nil
	}
	end := min(offset+limit, total)
	return append([]domain.RBACUnmatchedMember(nil), matched[offset:end]...), total, nil
}

// BindIdentity binds an external person to a platform account by hand. The
// binding wins over automatic matching and applies at once.
func (r *RbacRepo) BindIdentity(source, externalUserID string, userID int64, actor int64, now time.Time) error {
	source, externalUserID = strings.TrimSpace(source), strings.TrimSpace(externalUserID)
	if source == "" || externalUserID == "" || userID <= 0 {
		return ErrRBACIdentityUnknown
	}
	err := r.DB.Transaction(func(tx *gorm.DB) error {
		var rows []rbacDepartmentMemberRow
		if err := tx.Select("name").Where("source = ? AND external_user_id = ?", source, externalUserID).Limit(1).Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrRBACIdentityUnknown
		}
		if err := upsertColumns(tx, "rbac_external_identities", map[string]any{
			"source": source, "external_user_id": externalUserID, "user_id": userID, "external_name": rows[0].Name,
			"created_by": actor, "created_at": timePtr(now), "updated_at": timePtr(now),
		}, []string{"user_id", "external_name", "updated_at"}); err != nil {
			return err
		}
		if err := tx.Model(&rbacDepartmentMemberRow{}).Where("source = ? AND external_user_id = ?", source, externalUserID).
			Updates(map[string]any{"user_id": userID, "updated_at": timePtr(now)}).Error; err != nil {
			return err
		}
		return r.bumpRevision(tx, now)
	})
	if err != nil {
		return err
	}
	r.invalidate()
	return nil
}

// UnbindIdentity removes a manual binding; the person falls back to
// automatic matching, or to unmatched when that finds no account.
func (r *RbacRepo) UnbindIdentity(source, externalUserID, matchBy string, users []domain.UserIdentityRef, now time.Time) error {
	source, externalUserID = strings.TrimSpace(source), strings.TrimSpace(externalUserID)
	err := r.DB.Transaction(func(tx *gorm.DB) error {
		removed := tx.Where("source = ? AND external_user_id = ?", source, externalUserID).Delete(&rbacExternalIdentityRow{})
		if removed.Error != nil {
			return removed.Error
		}
		if removed.RowsAffected == 0 {
			return ErrRBACIdentityUnknown
		}
		byLogin, byStaff := rbacUserIndexes(users)
		userID := r.resolveRBACUser(externalUserID, nil, byLogin, byStaff, matchBy)
		if err := tx.Model(&rbacDepartmentMemberRow{}).Where("source = ? AND external_user_id = ?", source, externalUserID).
			Updates(map[string]any{"user_id": userID, "updated_at": timePtr(now)}).Error; err != nil {
			return err
		}
		return r.bumpRevision(tx, now)
	})
	if err != nil {
		return err
	}
	r.invalidate()
	return nil
}

// DepartmentMemberCounts counts the matched members of each department.
func (r *RbacRepo) DepartmentMemberCounts() map[string]int {
	var rows []struct {
		DepartmentID string
		Total        int
	}
	if err := r.DB.Raw("SELECT department_id, COUNT(*) AS total FROM rbac_department_members WHERE user_id > 0 GROUP BY department_id").Scan(&rows).Error; err != nil {
		return map[string]int{}
	}
	counts := make(map[string]int, len(rows))
	for _, row := range rows {
		counts[row.DepartmentID] = row.Total
	}
	return counts
}
