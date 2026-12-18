package repo

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agentflow/internal/domain"

	"gorm.io/gorm"
)

// RBACSyncSourceID identifies the single organization sync source.
const RBACSyncSourceID = domain.RBACSourceDingTalk

const (
	rbacDefaultSyncInterval      = 60
	rbacDefaultRootDepartmentID  = "1"
	rbacSyncSecretAAD            = "rbac-source|" + RBACSyncSourceID + "|app_secret"
	rbacSyncKindUnsupported      = "不支持的同步来源"
	rbacSyncMatchByInvalid       = "匹配方式只能是登录名或工号"
	rbacSyncIntervalInvalid      = "同步间隔只能是 0、30、60、360 或 1440 分钟"
	rbacSyncRootInvalid          = "根部门 ID 必须是数字"
	rbacSyncAppKeyRequired       = "请填写 AppKey"
	rbacSyncAppSecretRequired    = "请填写 AppSecret"
	rbacSyncAppSecretChangedHint = "换了 AppKey 就要重新填写 AppSecret"
)

var (
	// ErrRBACSyncLeaseHeld is returned while another sync holds the lease,
	// and to a caller trying to record a result for a lease it does not hold.
	ErrRBACSyncLeaseHeld = errors.New("组织架构正在同步，请稍后再试")
	// ErrRBACSourceMissing is returned when no sync source is configured.
	ErrRBACSourceMissing = errors.New("尚未配置组织架构来源")
)

// SyncSource returns the sync source without its secret. An unconfigured
// source comes back with the defaults instead of an error.
func (r *RbacRepo) SyncSource() (domain.RBACSyncSource, error) {
	var row rbacSyncSourceRow
	if err := r.DB.Where("id = ?", RBACSyncSourceID).Take(&row).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.RBACSyncSource{}, err
	}
	return rbacSyncSourceView(row, time.Now()), nil
}

func rbacSyncSourceView(row rbacSyncSourceRow, now time.Time) domain.RBACSyncSource {
	view := domain.RBACSyncSource{
		Kind:                row.Kind,
		AppKey:              row.AppKey,
		AppSecretConfigured: stringValue(row.AppSecret) != "",
		RootDepartmentID:    row.RootDepartmentID,
		MatchBy:             row.MatchBy,
		IntervalMinutes:     row.IntervalMinutes,
		Status:              row.LastSyncStatus,
		LeaseUntil:          row.LeaseUntil,
		LastStartedAt:       row.LastSyncStartedAt,
		LastFinishedAt:      row.LastSyncFinishedAt,
		LastError:           stringValue(row.LastSyncError),
		LastCounts:          rbacSyncCounts(row.LastSyncCounts),
		UpdatedAt:           rbacTime(row.Updated),
	}
	if view.RootDepartmentID == "" {
		view.RootDepartmentID = rbacDefaultRootDepartmentID
	}
	if view.MatchBy == "" {
		view.MatchBy = domain.RBACMatchByLoginName
	}
	if view.IntervalMinutes == 0 && row.LastSyncStatus == "" && row.AppKey == "" {
		view.IntervalMinutes = rbacDefaultSyncInterval
	}
	// A sync whose lease ran out without a result was interrupted, for
	// example by a restart; it is not still running.
	if view.Status == domain.RBACSyncStatusRunning && (row.LeaseUntil == nil || !row.LeaseUntil.After(now)) {
		view.Status = domain.RBACSyncStatusInterrupted
	}
	return view
}

func rbacSyncCounts(raw []byte) domain.RBACSyncCounts {
	var counts domain.RBACSyncCounts
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &counts)
	}
	return counts
}

// SaveSyncSource stores the sync source and returns it without the secret.
// An empty AppKey, root department or matching mode keeps the stored value;
// an empty appSecret keeps the sealed one unless the AppKey changes.
func (r *RbacRepo) SaveSyncSource(src domain.RBACSyncSource, appSecret string) (domain.RBACSyncSource, error) {
	src.Kind, src.AppKey = strings.ToLower(strings.TrimSpace(src.Kind)), strings.TrimSpace(src.AppKey)
	src.RootDepartmentID = strings.TrimSpace(src.RootDepartmentID)
	if src.Kind != domain.RBACSourceDingTalk {
		return domain.RBACSyncSource{}, errors.New(rbacSyncKindUnsupported)
	}
	if _, ok := domain.NormalizeRBACMatchBy(src.MatchBy); !ok {
		return domain.RBACSyncSource{}, errors.New(rbacSyncMatchByInvalid)
	}
	if !domain.RBACSyncIntervalAllowed(src.IntervalMinutes) {
		return domain.RBACSyncSource{}, errors.New(rbacSyncIntervalInvalid)
	}
	var saved domain.RBACSyncSource
	err := r.DB.Transaction(func(tx *gorm.DB) error {
		var row rbacSyncSourceRow
		err := tx.Where("id = ?", RBACSyncSourceID).Take(&row).Error
		found := err == nil
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if src.AppKey == "" {
			src.AppKey = row.AppKey
		}
		if src.AppKey == "" {
			return errors.New(rbacSyncAppKeyRequired)
		}
		if src.RootDepartmentID == "" {
			src.RootDepartmentID = row.RootDepartmentID
		}
		if src.RootDepartmentID == "" {
			src.RootDepartmentID = rbacDefaultRootDepartmentID
		}
		if !rbacDigits(src.RootDepartmentID) {
			return errors.New(rbacSyncRootInvalid)
		}
		secret := row.AppSecret
		switch appSecret = strings.TrimSpace(appSecret); {
		case appSecret != "":
			keyring := r.rbacKeyring()
			if keyring == nil {
				return ErrCredentialKeyMissing
			}
			sealed, err := keyring.Seal([]byte(appSecret), rbacSyncSecretAAD)
			if err != nil {
				return err
			}
			secret = stringPtr(sealed)
		case secret == nil || stringValue(secret) == "" || src.AppKey != row.AppKey:
			if appKeyChanged := src.AppKey != row.AppKey; appKeyChanged {
				return errors.New(rbacSyncAppSecretChangedHint)
			}
			return errors.New(rbacSyncAppSecretRequired)
		}
		// An empty matching mode keeps the stored one.
		if strings.TrimSpace(src.MatchBy) != "" {
			row.MatchBy, _ = domain.NormalizeRBACMatchBy(src.MatchBy)
		} else if row.MatchBy == "" {
			row.MatchBy = domain.RBACMatchByLoginName
		}
		row.Kind, row.AppKey, row.AppSecret = src.Kind, src.AppKey, secret
		row.RootDepartmentID, row.IntervalMinutes, row.Updated = src.RootDepartmentID, src.IntervalMinutes, timePtr(time.Now().UTC())
		if !found {
			row.ID, row.Created = RBACSyncSourceID, row.Updated
			err = tx.Create(&row).Error
		} else {
			err = tx.Save(&row).Error
		}
		saved = rbacSyncSourceView(row, time.Now())
		return err
	})
	if err != nil {
		return domain.RBACSyncSource{}, err
	}
	r.invalidate()
	return saved, nil
}

func rbacDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// SyncCredentials returns the AppKey and the unsealed AppSecret.
func (r *RbacRepo) SyncCredentials() (appKey, appSecret string, err error) {
	var row rbacSyncSourceRow
	if err := r.DB.Where("id = ?", RBACSyncSourceID).Take(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", ErrRBACSourceMissing
		}
		return "", "", err
	}
	if strings.TrimSpace(row.AppKey) == "" || stringValue(row.AppSecret) == "" {
		return "", "", ErrRBACSourceMissing
	}
	keyring := r.rbacKeyring()
	if keyring == nil {
		return "", "", ErrCredentialKeyMissing
	}
	plain, err := keyring.Open(stringValue(row.AppSecret), rbacSyncSecretAAD)
	if err != nil {
		return "", "", err
	}
	return row.AppKey, string(plain), nil
}

// AcquireSyncLease marks the source as syncing until `until`, unless another
// sync still holds a valid lease. Several replicas share one database, so the
// lease is what keeps them from syncing at the same time.
func (r *RbacRepo) AcquireSyncLease(owner string, now, until time.Time) (bool, error) {
	updated := r.DB.Model(&rbacSyncSourceRow{}).
		Where("id = ? AND (lease_until IS NULL OR lease_until < ?)", RBACSyncSourceID, now).
		Updates(map[string]any{
			"lease_until": timePtr(until), "lease_by": owner,
			"last_sync_status": domain.RBACSyncStatusRunning, "last_sync_started_at": timePtr(now), "updated_at": timePtr(now),
		})
	return updated.RowsAffected == 1, updated.Error
}

// FinishSync records the outcome of a sync and releases the lease. Only the
// lease holder may finish it.
func (r *RbacRepo) FinishSync(owner string, now time.Time, status, message string, counts domain.RBACSyncCounts) error {
	values := map[string]any{
		"lease_until": nil, "lease_by": "",
		"last_sync_status": status, "last_sync_finished_at": timePtr(now), "last_sync_error": nil,
		"last_sync_counts": mustJSON(counts), "updated_at": timePtr(now),
	}
	if message != "" {
		values["last_sync_error"] = message
	}
	updated := r.DB.Model(&rbacSyncSourceRow{}).Where("id = ? AND lease_by = ?", RBACSyncSourceID, owner).Updates(values)
	if updated.Error != nil {
		return updated.Error
	}
	if updated.RowsAffected == 0 {
		return ErrRBACSyncLeaseHeld
	}
	return nil
}
