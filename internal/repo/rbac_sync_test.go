package repo

import (
	"errors"
	"testing"
	"time"

	"agentflow/internal/credcrypt"
	"agentflow/internal/domain"
)

func TestRBACSyncSourceAndLease(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rbacEnable(t)
	if _, _, err := s.SyncCredentials(); !errors.Is(err, ErrRBACSourceMissing) {
		t.Fatalf("credentials before configuration: %v", err)
	}
	now := time.Now().UTC()
	src, err := s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, AppKey: "ding-demo", RootDepartmentID: "2", MatchBy: domain.RBACMatchByStaffID, IntervalMinutes: 30}, "secret-demo")
	if err != nil || !src.Configured() || src.AppKey != "ding-demo" || !src.AppSecretConfigured || src.IntervalMinutes != 30 {
		t.Fatalf("saved source = %+v %v", src, err)
	}
	for _, bad := range []struct {
		src    domain.RBACSyncSource
		secret string
		why    string
	}{
		{domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, IntervalMinutes: 15}, "x", "同步间隔只能是 0、30、60、360 或 1440"},
		{domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, MatchBy: "email"}, "x", "匹配方式无效"},
		{domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, RootDepartmentID: "root"}, "x", "根部门必须是数字"},
		{domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, AppKey: "other"}, "", "换了 AppKey 就要重新填 Secret"},
	} {
		if _, err := s.SaveSyncSource(bad.src, bad.secret); err == nil {
			t.Errorf("%s: want an error", bad.why)
		}
	}
	// 留空表示保留已有值。
	if src, err = s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, IntervalMinutes: 60}, ""); err != nil ||
		src.AppKey != "ding-demo" || src.RootDepartmentID != "2" || !src.AppSecretConfigured || src.MatchBy != domain.RBACMatchByStaffID {
		t.Fatalf("kept source = %+v %v", src, err)
	}
	key, secret, err := s.SyncCredentials()
	if err != nil || key != "ding-demo" || secret != "secret-demo" {
		t.Fatalf("credentials = %q %q %v", key, secret, err)
	}
	// 库里只能有加密后的 Secret。
	var stored rbacSyncSourceRow
	if err := s.DB.Where("id = ?", RBACSyncSourceID).Take(&stored).Error; err != nil || stored.AppSecret == nil ||
		*stored.AppSecret == "secret-demo" || !credcrypt.IsSealed(*stored.AppSecret) {
		t.Fatalf("the app secret must be stored sealed: %+v %v", stored.AppSecret, err)
	}
	s.SetCredentialKeyring(nil)
	if _, err := s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk}, "another"); !errors.Is(err, ErrCredentialKeyMissing) {
		t.Fatalf("sealing without a keyring: %v", err)
	}
	s.SetCredentialKeyring(testCredentialKeyring)

	// 租约：没到期时别人拿不到，到期后可以接管，只有持有者能写结果。
	if ok, _ := s.AcquireSyncLease("a", now, now.Add(15*time.Minute)); !ok {
		t.Fatal("the first caller must take the lease")
	}
	if ok, _ := s.AcquireSyncLease("b", now.Add(time.Minute), now.Add(16*time.Minute)); ok {
		t.Fatal("a valid lease must be exclusive")
	}
	if view, _ := s.SyncSource(); view.Status != domain.RBACSyncStatusRunning {
		t.Fatalf("status while syncing = %q", view.Status)
	}
	if err := s.FinishSync("intruder", now.Add(2*time.Minute), domain.RBACSyncStatusSuccess, "", domain.RBACSyncCounts{Members: 3}); !errors.Is(err, ErrRBACSyncLeaseHeld) {
		t.Fatalf("a non-holder must not finish the sync: %v", err)
	}
	if ok, _ := s.AcquireSyncLease("b", now.Add(16*time.Minute), now.Add(31*time.Minute)); !ok {
		t.Fatal("an expired lease must be taken over")
	}
	if err := s.FinishSync("b", now.Add(17*time.Minute), domain.RBACSyncStatusFailed, "boom", domain.RBACSyncCounts{}); err != nil {
		t.Fatal(err)
	}
	view, err := s.SyncSource()
	if err != nil || view.Status != domain.RBACSyncStatusFailed || view.LastError != "boom" || view.LeaseUntil != nil || view.LastFinishedAt == nil {
		t.Fatalf("finished source = %+v %v", view, err)
	}
}

// 同步到一半进程挂了：租约过期后状态显示“中断”，而不是一直显示同步中。
func TestRBACSyncSourceReportsInterruptedSync(t *testing.T) {
	s, err := OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	now := time.Now().UTC()
	if err := s.DB.Create(&rbacSyncSourceRow{ID: domain.RBACSourceDingTalk, Kind: domain.RBACSourceDingTalk, AppKey: "ding-demo", MatchBy: domain.RBACMatchByLoginName, IntervalMinutes: 60,
		LastSyncStatus: domain.RBACSyncStatusRunning, LeaseBy: "dead-replica", LeaseUntil: timePtr(now.Add(-time.Minute)), LastSyncStartedAt: timePtr(now.Add(-time.Hour)), Created: timePtr(now), Updated: timePtr(now)}).Error; err != nil {
		t.Fatal(err)
	}
	view, err := s.SyncSource()
	if err != nil || view.Status != domain.RBACSyncStatusInterrupted {
		t.Fatalf("a sync whose lease expired must be reported as interrupted: %+v %v", view, err)
	}
}
