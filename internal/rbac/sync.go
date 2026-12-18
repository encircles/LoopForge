package rbac

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/repo"
)

const (
	// SyncLeaseTTL is how long a sync lease lasts. A sync that crashes frees
	// its lease by expiry; the largest accepted organization syncs well
	// within it.
	SyncLeaseTTL = 15 * time.Minute
	// SyncFailureRetry is how soon a failed sync is attempted again.
	SyncFailureRetry = 5 * time.Minute

	syncPollInterval = time.Minute
	syncInterrupted  = "同步被中断"
)

// Optional overrides for reaching DingTalk through a corporate proxy.
const (
	envDingTalkAPIBase  = "AGENTFLOW_RBAC_DINGTALK_API_BASE"
	envDingTalkTokenURL = "AGENTFLOW_RBAC_DINGTALK_TOKEN_URL"
)

// Syncer keeps the stored organization in step with its source. Syncs are
// guarded by a lease in the database, so replicas of the platform can run
// the same loop without syncing twice.
type Syncer struct {
	store        *repo.Store
	owner        string
	now          func() time.Time
	leaseTTL     time.Duration
	failureRetry time.Duration
	newSource    func(kind, appKey, appSecret, rootDepartmentID string) (Source, error)
}

func NewSyncer(store *repo.Store) *Syncer {
	return &Syncer{
		store:        store,
		owner:        syncOwner(),
		now:          time.Now,
		leaseTTL:     SyncLeaseTTL,
		failureRetry: SyncFailureRetry,
		newSource:    dingTalkSourceFromEnv,
	}
}

// syncOwner names this process in the lease, so a result can be told apart
// from another replica's.
func syncOwner() string {
	host, _ := os.Hostname()
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	return fmt.Sprintf("%s/%d/%s", host, os.Getpid(), hex.EncodeToString(suffix))
}

func dingTalkSourceFromEnv(kind, appKey, appSecret, rootDepartmentID string) (Source, error) {
	return NewDingTalkSource(DingTalkOptions{
		AppKey:           appKey,
		AppSecret:        appSecret,
		RootDepartmentID: rootDepartmentID,
		APIBase:          strings.TrimSpace(os.Getenv(envDingTalkAPIBase)),
		TokenURL:         strings.TrimSpace(os.Getenv(envDingTalkTokenURL)),
	}), nil
}

// Sync runs one sync to the end: it returns once the organization is applied
// or the failure is recorded.
func (s *Syncer) Sync(ctx context.Context) error {
	src, err := s.begin()
	if err != nil {
		return err
	}
	return s.run(ctx, src)
}

// Trigger starts one sync in the background and returns at once. The lease is
// taken before returning, so a sync that is already running is reported here.
func (s *Syncer) Trigger(ctx context.Context) error {
	src, err := s.begin()
	if err != nil {
		return err
	}
	go func() { _ = s.run(context.WithoutCancel(ctx), src) }()
	return nil
}

// begin reads the source and takes the lease.
func (s *Syncer) begin() (domain.RBACSyncSource, error) {
	src, err := s.store.SyncSource()
	if err != nil {
		return src, err
	}
	if !src.Configured() {
		return src, repo.ErrRBACSourceMissing
	}
	now := s.now()
	acquired, err := s.store.AcquireSyncLease(s.owner, now, now.Add(s.leaseTTL))
	if err != nil {
		return src, err
	}
	if !acquired {
		return src, repo.ErrRBACSyncLeaseHeld
	}
	return src, nil
}

func (s *Syncer) run(ctx context.Context, src domain.RBACSyncSource) error {
	counts, err := s.fetch(ctx, src)
	if err != nil {
		message := err.Error()
		if ctx.Err() != nil {
			message = syncInterrupted
		}
		_ = s.store.FinishSync(s.owner, s.now(), domain.RBACSyncStatusFailed, message, domain.RBACSyncCounts{})
		return err
	}
	return s.store.FinishSync(s.owner, s.now(), domain.RBACSyncStatusSuccess, "", counts)
}

// fetch reads the organization and applies it. Every error leaves the stored
// organization untouched.
func (s *Syncer) fetch(ctx context.Context, src domain.RBACSyncSource) (domain.RBACSyncCounts, error) {
	appKey, appSecret, err := s.store.SyncCredentials()
	if err != nil {
		return domain.RBACSyncCounts{}, err
	}
	source, err := s.newSource(src.Kind, appKey, appSecret, src.RootDepartmentID)
	if err != nil {
		return domain.RBACSyncCounts{}, err
	}
	snapshot, err := source.Fetch(ctx)
	if err != nil {
		return domain.RBACSyncCounts{}, err
	}
	// A cancelled sync must not apply what was fetched: the source's answer
	// for departments it never reached is absence, and absence deactivates
	// departments.
	if err := ctx.Err(); err != nil {
		return domain.RBACSyncCounts{}, fmt.Errorf("组织架构同步被中断（%w），本次不落库", err)
	}
	return s.store.ApplyOrgSnapshot(snapshot, src.MatchBy, s.store.UserIdentityRefs(), s.now())
}

// Due reports whether the automatic sync should run at now.
func (s *Syncer) Due(now time.Time) bool {
	src, err := s.store.SyncSource()
	if err != nil || !src.Configured() || src.IntervalMinutes <= 0 {
		return false
	}
	// Another replica is syncing right now.
	if src.Status == domain.RBACSyncStatusRunning && src.LeaseUntil != nil && src.LeaseUntil.After(now) {
		return false
	}
	if src.LastFinishedAt == nil {
		return true
	}
	wait := time.Duration(src.IntervalMinutes) * time.Minute
	if src.Status != domain.RBACSyncStatusSuccess {
		wait = s.failureRetry
	}
	return now.Sub(*src.LastFinishedAt) >= wait
}

// Run checks once and then every minute until ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	s.check(ctx)
	ticker := time.NewTicker(syncPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.check(ctx)
		}
	}
}

func (s *Syncer) check(ctx context.Context) {
	if s.Due(s.now()) {
		_ = s.Sync(ctx)
	}
}
