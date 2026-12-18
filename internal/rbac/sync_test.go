package rbac

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/repo"
)

type fakeSource struct {
	mu       sync.Mutex
	snapshot domain.RBACOrgSnapshot
	err      error
	calls    int
}

func (f *fakeSource) Kind() string { return domain.RBACSourceDingTalk }

// fail makes the next and later fetches return err.
func (f *fakeSource) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeSource) Fetch(context.Context) (domain.RBACOrgSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.snapshot, f.err
}

func (f *fakeSource) fetches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newSyncerFixture(t *testing.T) (*repo.Store, *Syncer, *fakeSource) {
	t.Helper()
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, AppKey: "ding-demo", IntervalMinutes: 60}, "secret-demo"); err != nil {
		t.Fatal(err)
	}
	fake := &fakeSource{snapshot: domain.RBACOrgSnapshot{
		Source: domain.RBACSourceDingTalk,
		Departments: []domain.RBACDepartment{
			{ID: "dingtalk:1", Source: domain.RBACSourceDingTalk, ExternalID: "1", Name: "示例公司", Path: "示例公司", Active: true},
			{ID: "dingtalk:3", Source: domain.RBACSourceDingTalk, ExternalID: "3", ParentID: "dingtalk:1", Name: "平台组", Path: "示例公司 / 平台组", Depth: 1, Active: true},
		},
		Members: []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "demo-owner", Name: "项目负责人"}},
	}}
	syncer := NewSyncer(s)
	syncer.now = func() time.Time { return time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC) }
	syncer.newSource = func(kind, appKey, appSecret, root string) (Source, error) { return fake, nil }
	return s, syncer, fake
}

// 适配器拿到的是解封后的凭据和来源配置，不是库里加密过的值。
func TestSyncerPassesUnsealedCredentialsToTheSource(t *testing.T) {
	s, syncer, _ := newSyncerFixture(t)
	if _, err := s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, RootDepartmentID: "12"}, ""); err != nil {
		t.Fatal(err)
	}
	var gotKind, gotAppKey, gotAppSecret, gotRoot string
	syncer.newSource = func(kind, appKey, appSecret, root string) (Source, error) {
		gotKind, gotAppKey, gotAppSecret, gotRoot = kind, appKey, appSecret, root
		return &fakeSource{snapshot: domain.RBACOrgSnapshot{Source: domain.RBACSourceDingTalk}}, nil
	}
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotKind != domain.RBACSourceDingTalk || gotAppKey != "ding-demo" || gotAppSecret != "secret-demo" || gotRoot != "12" {
		t.Fatalf("the source was built from %q %q %q %q", gotKind, gotAppKey, gotAppSecret, gotRoot)
	}
}

// 默认的来源工厂按环境变量覆盖钉钉地址，供走企业代理的部署使用。
func TestDingTalkSourceFromEnvOverridesEndpoints(t *testing.T) {
	t.Setenv("AGENTFLOW_RBAC_DINGTALK_API_BASE", "https://contact.example.test/")
	t.Setenv("AGENTFLOW_RBAC_DINGTALK_TOKEN_URL", "https://contact.example.test/token")
	source, err := dingTalkSourceFromEnv(domain.RBACSourceDingTalk, "k", "s", "5")
	if err != nil {
		t.Fatal(err)
	}
	dingtalk := source.(*DingTalkSource)
	if dingtalk.APIBase != "https://contact.example.test" || dingtalk.TokenURL != "https://contact.example.test/token" ||
		dingtalk.AppKey != "k" || dingtalk.AppSecret != "s" || dingtalk.RootDepartmentID != "5" {
		t.Fatalf("source options = %+v", dingtalk.DingTalkOptions)
	}
}

func syncStatus(t *testing.T, s *repo.Store) domain.RBACSyncSource {
	t.Helper()
	view, err := s.SyncSource()
	if err != nil {
		t.Fatal(err)
	}
	return view
}

// 同步中途取消：结果必须以失败结束、库里保持原样，而不是把截断的组织落库。
func TestSyncerCancelledSyncLeavesTheOrganizationAlone(t *testing.T) {
	s, syncer, _ := newSyncerFixture(t)
	// 先成功同步一次，作为“已有组织”。
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	hanging := &hangingSource{}
	syncer.newSource = func(kind, appKey, appSecret, root string) (Source, error) { return hanging, nil }
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	if err := syncer.Sync(ctx); err == nil {
		t.Fatal("a cancelled sync must be reported as failed")
	}
	view := syncStatus(t, s)
	if view.Status != domain.RBACSyncStatusFailed {
		t.Fatalf("the cancelled sync must be recorded as failed: %+v", view)
	}
	snap, ok := s.Snapshot()
	if !ok || len(snap.Departments) != 2 {
		t.Fatalf("the first sync's organization must survive: ok=%v departments=%d", ok, len(snap.Departments))
	}
}

// hangingSource 模拟一次取消时还在拉取的同步：Fetch 挂住直到 ctx 取消。
type hangingSource struct{}

func (h *hangingSource) Kind() string { return domain.RBACSourceDingTalk }

func (h *hangingSource) Fetch(ctx context.Context) (domain.RBACOrgSnapshot, error) {
	<-ctx.Done()
	return domain.RBACOrgSnapshot{Source: domain.RBACSourceDingTalk}, ctx.Err()
}

func TestSyncerSyncAppliesSnapshot(t *testing.T) {
	s, syncer, fake := newSyncerFixture(t)
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	snap, ok := s.Snapshot()
	if fake.fetches() != 1 || !ok || len(snap.Departments) != 2 {
		t.Fatalf("fetches %d, snapshot ok=%v with %d departments", fake.fetches(), ok, len(snap.Departments))
	}
	if view := syncStatus(t, s); view.Status != domain.RBACSyncStatusSuccess || view.LastCounts.Matched != 1 || view.LastError != "" {
		t.Fatalf("status = %+v", view)
	}
}

func TestSyncerSyncReportsFailure(t *testing.T) {
	s, syncer, fake := newSyncerFixture(t)
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.fail(errors.New("boom"))
	if err := syncer.Sync(context.Background()); err == nil {
		t.Fatal("a failed fetch must be reported")
	}
	if view := syncStatus(t, s); view.Status != domain.RBACSyncStatusFailed || !strings.Contains(view.LastError, "boom") {
		t.Fatalf("status = %+v", view)
	}
	if snap, ok := s.Snapshot(); !ok || len(snap.Departments) != 2 {
		t.Fatal("a failed sync must leave the organization intact")
	}
}

func TestSyncerLeaseIsExclusive(t *testing.T) {
	s, syncer, fake := newSyncerFixture(t)
	now := time.Now().UTC()
	if ok, _ := s.AcquireSyncLease("other-replica", now, now.Add(SyncLeaseTTL)); !ok {
		t.Fatal("the other replica must take the lease")
	}
	if err := syncer.Sync(context.Background()); !errors.Is(err, repo.ErrRBACSyncLeaseHeld) {
		t.Fatalf("sync while another replica holds the lease: %v", err)
	}
	if err := syncer.Trigger(context.Background()); !errors.Is(err, repo.ErrRBACSyncLeaseHeld) {
		t.Fatalf("trigger while another replica holds the lease: %v", err)
	}
	if fake.fetches() != 0 {
		t.Fatal("the source must not be fetched without the lease")
	}
	if view := syncStatus(t, s); view.LastError != "" {
		t.Fatalf("a refused sync must not overwrite the last result: %+v", view)
	}
}

// 没有配置来源时明确报错，而不是悄悄什么都不做。
func TestSyncerNeedsASource(t *testing.T) {
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := NewSyncer(s).Trigger(context.Background()); !errors.Is(err, repo.ErrRBACSourceMissing) {
		t.Fatalf("sync without a configured source: %v", err)
	}
}

func TestSyncerTriggerRunsInBackground(t *testing.T) {
	s, syncer, fake := newSyncerFixture(t)
	if err := syncer.Trigger(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for syncStatus(t, s).Status != domain.RBACSyncStatusSuccess {
		if time.Now().After(deadline) {
			t.Fatalf("the background sync did not finish: %+v", syncStatus(t, s))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if fake.fetches() != 1 {
		t.Fatalf("fetches %d", fake.fetches())
	}
}

func TestSyncerRunSyncsWhenDue(t *testing.T) {
	s, syncer, fake := newSyncerFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		syncer.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for syncStatus(t, s).Status != domain.RBACSyncStatusSuccess {
		if time.Now().After(deadline) {
			t.Fatalf("Run did not sync a due source: %+v", syncStatus(t, s))
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
	if fake.fetches() != 1 {
		t.Fatalf("fetches %d", fake.fetches())
	}
}

func TestSyncerDue(t *testing.T) {
	s, syncer, fake := newSyncerFixture(t)
	base := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	if !syncer.Due(base) {
		t.Fatal("a source that never synced is due")
	}
	if err := syncer.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at   time.Time
		want bool
		why  string
	}{
		{base.Add(10 * time.Minute), false, "上次成功还不到 60 分钟"},
		{base.Add(61 * time.Minute), true, "上次成功已过 60 分钟"},
	} {
		if got := syncer.Due(tc.at); got != tc.want {
			t.Errorf("Due(%s) = %v, want %v (%s)", tc.at.Format("15:04"), got, tc.want, tc.why)
		}
	}
	fake.fail(errors.New("boom"))
	failedAt := base.Add(62 * time.Minute)
	syncer.now = func() time.Time { return failedAt }
	if err := syncer.Sync(context.Background()); err == nil {
		t.Fatal("expected the failed sync")
	}
	for _, tc := range []struct {
		minutes int
		want    bool
		why     string
	}{
		{4, false, "失败后 5 分钟内不重试"},
		{6, true, "失败 5 分钟后重试"},
	} {
		if got := syncer.Due(failedAt.Add(time.Duration(tc.minutes) * time.Minute)); got != tc.want {
			t.Errorf("after failure +%d min: Due = %v, want %v (%s)", tc.minutes, got, tc.want, tc.why)
		}
	}
	if _, err := s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, IntervalMinutes: 0}, ""); err != nil {
		t.Fatal(err)
	}
	if syncer.Due(base.Add(48 * time.Hour)) {
		t.Fatal("interval 0 means manual only")
	}
}
