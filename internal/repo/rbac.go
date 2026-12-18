package repo

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"agentflow/internal/credcrypt"
	"agentflow/internal/domain"

	"gorm.io/gorm"
)

const rbacEnabledEnv = "AGENTFLOW_RBAC_ENABLED"

const (
	// rbacRevisionPollInterval is how often a process compares its snapshot's
	// revision with rbac_meta, so a change made elsewhere shows up within it.
	rbacRevisionPollInterval = 5 * time.Second
	// rbacSnapshotMaxAge forces a full reload now and then, which picks up
	// changes that do not bump the revision (there are none by design, but a
	// reload is cheap).
	rbacSnapshotMaxAge = time.Minute
)

// RBACEnabled reports whether organization RBAC takes part in authorization.
// While it is off no request path reads or writes an rbac_ table.
func RBACEnabled() bool {
	value := strings.TrimSpace(os.Getenv(rbacEnabledEnv))
	enabled, err := strconv.ParseBool(value)
	return err == nil && enabled
}

func (r *RbacRepo) setCredentialKeyring(k *credcrypt.Keyring) {
	r.keyringMu.Lock()
	defer r.keyringMu.Unlock()
	r.keyring = k
}

// rbacKeyring returns the keyring that seals the sync source secret. It is
// named apart from UsersRepo.credentialKeyring: both are promoted onto Store,
// and one name would make the selector ambiguous there.
func (r *RbacRepo) rbacKeyring() *credcrypt.Keyring {
	r.keyringMu.RLock()
	defer r.keyringMu.RUnlock()
	return r.keyring
}

func (r *RbacRepo) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// Snapshot returns the permission state this process is serving. ok is false
// while RBAC is disabled, or when the state could not be read and nothing was
// cached; callers grant nothing in that case.
func (r *RbacRepo) Snapshot() (domain.RBACState, bool) {
	if r == nil || !RBACEnabled() {
		return domain.RBACState{}, false
	}
	return r.refresh()
}

// refresh serves the cached snapshot inside the poll interval and otherwise
// compares the revision, reloading only when it changed.
func (r *RbacRepo) refresh() (domain.RBACState, bool) {
	now := r.clock()
	r.mu.RLock()
	fresh := r.loaded && now.Sub(r.checkedAt) < rbacRevisionPollInterval && now.Sub(r.loadedAt) < rbacSnapshotMaxAge
	snapshot := r.snapshot
	r.mu.RUnlock()
	if fresh {
		return snapshot, true
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loaded && now.Sub(r.checkedAt) < rbacRevisionPollInterval && now.Sub(r.loadedAt) < rbacSnapshotMaxAge {
		return r.snapshot, true
	}
	if r.loaded && now.Sub(r.loadedAt) < rbacSnapshotMaxAge {
		if revision, err := r.storedRevision(); err == nil && revision == r.snapshot.Revision {
			r.checkedAt = now
			return r.snapshot, true
		}
	}
	snapshot, err := r.load()
	if err != nil {
		// Keep serving the last good snapshot and do not retry before the
		// next poll; with nothing cached there is nothing to grant.
		r.checkedAt = now
		if r.loaded {
			return r.snapshot, true
		}
		return domain.RBACState{}, false
	}
	r.snapshot, r.loaded, r.loadedAt, r.checkedAt = snapshot, true, now, now
	return snapshot, true
}

func (r *RbacRepo) storedRevision() (int64, error) {
	var revision int64
	err := r.DB.Raw("SELECT revision FROM rbac_meta WHERE id = 1").Scan(&revision).Error
	return revision, err
}

// load reads roles, departments, matched members and project bindings and
// builds the state the permission math runs on. Unmatched members never
// enter memory.
func (r *RbacRepo) load() (domain.RBACState, error) {
	revision, err := r.storedRevision()
	if err != nil {
		return domain.RBACState{}, err
	}
	var roleRows []rbacRoleRow
	if err := r.DB.Order("name").Find(&roleRows).Error; err != nil {
		return domain.RBACState{}, err
	}
	var departmentRows []rbacDepartmentRow
	if err := r.DB.Order("path, id").Find(&departmentRows).Error; err != nil {
		return domain.RBACState{}, err
	}
	var memberRows []rbacDepartmentMemberRow
	if err := r.DB.Select("department_id", "external_user_id", "user_id").Where("user_id > 0").Find(&memberRows).Error; err != nil {
		return domain.RBACState{}, err
	}
	var bindingRows []rbacProjectDepartmentRow
	if err := r.DB.Order("project_id, department_id").Find(&bindingRows).Error; err != nil {
		return domain.RBACState{}, err
	}

	roles := make([]domain.RBACRole, 0, len(roleRows))
	for _, row := range roleRows {
		roles = append(roles, row.toDomain())
	}
	departments := make([]domain.RBACDepartment, 0, len(departmentRows))
	for _, row := range departmentRows {
		departments = append(departments, row.toDomain())
	}
	members := make([]domain.RBACMember, 0, len(memberRows))
	for _, row := range memberRows {
		members = append(members, domain.RBACMember{DepartmentID: row.DepartmentID, ExternalUserID: row.ExternalUserID, UserID: row.UserID})
	}
	projects := map[string][]string{}
	for _, row := range bindingRows {
		projects[row.ProjectID] = append(projects[row.ProjectID], row.DepartmentID)
	}
	return domain.NewRBACState(revision, roles, departments, members, projects), nil
}

// invalidate makes the next read compare the revision. Every write to an
// rbac_ table calls it after committing.
func (r *RbacRepo) invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.checkedAt = time.Time{}
	r.mu.Unlock()
}

// bumpRevision advances the revision counter inside the caller's transaction,
// so other processes reload their snapshot once the write is visible.
func (r *RbacRepo) bumpRevision(tx *gorm.DB, now time.Time) error {
	if _, err := insertIgnore(tx, "rbac_meta", map[string]any{"id": 1, "revision": 0}); err != nil {
		return err
	}
	return tx.Exec("UPDATE rbac_meta SET revision = revision + 1, updated_at = ? WHERE id = 1", timePtr(now)).Error
}

// UserLinked is told that an account was written. Unmatched members whose
// external id is the account's login name, or its staff id when the sync
// source matches by staff id, are linked to the account at once instead of
// waiting for the next sync. It never reports failure to the caller: the
// next sync matches everyone again.
func (r *RbacRepo) UserLinked(ref domain.UserIdentityRef) {
	if r == nil || !RBACEnabled() || ref.UserID <= 0 {
		return
	}
	login, staff := strings.ToLower(strings.TrimSpace(ref.LoginName)), ""
	if ref.StaffID > 0 {
		staff = strconv.Itoa(ref.StaffID)
	}
	if login == "" && staff == "" {
		return
	}
	matchBy, err := r.storedMatchBy()
	if err != nil {
		return
	}
	var condition string
	var arg any
	switch matchBy {
	case domain.RBACMatchByStaffID:
		if staff == "" {
			return
		}
		condition, arg = "external_user_id = ?", staff
	default:
		if login == "" {
			return
		}
		condition, arg = "LOWER(external_user_id) = ?", login
	}
	now := time.Now().UTC()
	linked := false
	err = r.DB.Transaction(func(tx *gorm.DB) error {
		updated := tx.Model(&rbacDepartmentMemberRow{}).Where("user_id = 0 AND "+condition, arg).
			Updates(map[string]any{"user_id": ref.UserID, "updated_at": timePtr(now)})
		if updated.Error != nil {
			return updated.Error
		}
		linked = updated.RowsAffected > 0
		if !linked {
			return nil
		}
		return r.bumpRevision(tx, now)
	})
	if err == nil && linked {
		r.invalidate()
	}
}

// storedMatchBy returns the account matching mode of the sync source; an
// unconfigured source matches by login name.
func (r *RbacRepo) storedMatchBy() (string, error) {
	var row rbacSyncSourceRow
	if err := r.DB.Select("match_by").Where("id = ?", domain.RBACSourceDingTalk).Take(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.RBACMatchByLoginName, nil
		}
		return "", err
	}
	matchBy, ok := domain.NormalizeRBACMatchBy(row.MatchBy)
	if !ok {
		return domain.RBACMatchByLoginName, nil
	}
	return matchBy, nil
}

// HasPermission reports whether one of the user's roles grants permission.
func (r *RbacRepo) HasPermission(userID int64, permission string) bool {
	if r == nil || !RBACEnabled() || userID <= 0 {
		return false
	}
	snapshot, ok := r.refresh()
	return ok && snapshot.HasPermission(userID, permission)
}

// ProjectScope is the set of departments whose projects the user may use
// permission on.
func (r *RbacRepo) ProjectScope(userID int64, permission string) domain.RBACProjectScope {
	if r == nil || !RBACEnabled() || userID <= 0 {
		return domain.RBACProjectScope{}
	}
	snapshot, ok := r.refresh()
	if !ok {
		return domain.RBACProjectScope{}
	}
	return snapshot.ProjectScope(userID, permission)
}

// ProjectAllowed reports whether organization RBAC lets userID use permission
// on the project. It answers for RBAC alone; the owner and member rules are
// applied by ProjectReadable and ProjectWritable.
func (r *RbacRepo) ProjectAllowed(userID int64, permission, projectID string) bool {
	if r == nil || !RBACEnabled() || userID <= 0 || projectID == "" {
		return false
	}
	snapshot, ok := r.refresh()
	if !ok {
		return false
	}
	return snapshot.ProjectScope(userID, permission).Allows(snapshot.ProjectDepartments[projectID])
}

// ProjectReadable reports whether userID may read the project: as its owner
// or member, or through organization RBAC. Open projects are handled by the
// callers that own that rule.
func (r *RbacRepo) ProjectReadable(userID int64, p domain.Project) bool {
	return p.HasMember(userID) || r.ProjectAllowed(userID, domain.RBACPermProjectRead, p.ID)
}

// ProjectWritable reports whether userID may change the project's content: as
// its owner or a non-viewer member, or through organization RBAC.
func (r *RbacRepo) ProjectWritable(userID int64, p domain.Project) bool {
	return p.HasWritableMember(userID) || r.ProjectAllowed(userID, domain.RBACPermProjectWrite, p.ID)
}

// ProjectDepartments lists the active departments the project is attached to.
func (r *RbacRepo) ProjectDepartments(projectID string) []string {
	if r == nil || !RBACEnabled() || projectID == "" {
		return nil
	}
	snapshot, ok := r.refresh()
	if !ok {
		return nil
	}
	departments := snapshot.ProjectDepartments[projectID]
	if len(departments) == 0 {
		return nil
	}
	return append([]string(nil), departments...)
}
