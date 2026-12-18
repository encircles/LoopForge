package rbac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"agentflow/internal/domain"
)

// DingTalk contact APIs this adapter calls. Only userid and name are read for
// each person, which keeps the app to the basic contact read permissions.
const (
	dingtalkDefaultAPIBase  = "https://oapi.dingtalk.com"
	dingtalkDefaultTokenURL = "https://api.dingtalk.com/v1.0/oauth2/accessToken"

	dingtalkPathDepartmentGet  = "/topapi/v2/department/get"
	dingtalkPathDepartmentList = "/topapi/v2/department/listsub"
	dingtalkPathUserList       = "/topapi/user/listsimple"

	dingtalkMaxPageSize = 100
	dingtalkMaxAttempts = 3
	dingtalkMaxResponse = 4 << 20
	dingtalkUserAgent   = "loopforge-dingtalk-contact/1"
	dingtalkPathPadding = " / "

	// Error codes. -1 and 90018 are transient; 40014, 42001 and 40001 mean
	// the access token is no longer valid; 60003 names a department that no
	// longer exists; 60011 and 88 mean the app lacks a contact permission.
	dingtalkCodeBusy       = -1
	dingtalkCodeThrottled  = 90018
	dingtalkCodeNotFound   = 60003
	dingtalkCodeDeniedHint = "钉钉通讯录权限不足（errcode %d）：请在开发者后台开通通讯录部门信息和部门成员读权限，并确认应用的通讯录可见范围覆盖了要同步的部门"
)

var dingtalkTransientCodes = map[int]bool{dingtalkCodeBusy: true, dingtalkCodeThrottled: true}
var dingtalkTokenCodes = map[int]bool{40014: true, 42001: true, 40001: true}

// ErrDingTalkLimit is returned when the organization is larger than the
// adapter was told to accept; nothing is applied in that case.
var ErrDingTalkLimit = errors.New("组织规模超出上限")

// DingTalkOptions configures DingTalkSource. Zero values take the defaults:
// page size 100, 5000 departments, 200000 members, depth 64, 4 workers, one
// request every 40 ms, a 500 ms retry backoff and root department 1.
type DingTalkOptions struct {
	AppKey             string
	AppSecret          string
	RootDepartmentID   string
	APIBase            string
	TokenURL           string
	HTTPClient         *http.Client
	PageSize           int
	MaxDepartments     int
	MaxMembers         int
	MaxDepth           int
	Concurrency        int
	MinRequestInterval time.Duration
	RetryBackoff       time.Duration
	Now                func() time.Time
}

// DingTalkSource reads the whole organization through the DingTalk contact
// APIs. The options stay writable so a caller can tighten the limits.
type DingTalkSource struct {
	DingTalkOptions

	client *http.Client
	now    func() time.Time

	tokenMu   sync.Mutex
	token     string
	expiresAt time.Time

	rateMu sync.Mutex
	nextAt time.Time
}

func NewDingTalkSource(opts DingTalkOptions) *DingTalkSource {
	if opts.APIBase == "" {
		opts.APIBase = dingtalkDefaultAPIBase
	}
	opts.APIBase = strings.TrimRight(opts.APIBase, "/")
	if opts.TokenURL == "" {
		opts.TokenURL = dingtalkDefaultTokenURL
	}
	if opts.PageSize <= 0 || opts.PageSize > dingtalkMaxPageSize {
		opts.PageSize = dingtalkMaxPageSize
	}
	if opts.MaxDepartments <= 0 {
		opts.MaxDepartments = 5000
	}
	if opts.MaxMembers <= 0 {
		opts.MaxMembers = 200000
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 64
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.MinRequestInterval <= 0 {
		opts.MinRequestInterval = 40 * time.Millisecond
	}
	if opts.RetryBackoff <= 0 {
		opts.RetryBackoff = 500 * time.Millisecond
	}
	if opts.RootDepartmentID == "" {
		opts.RootDepartmentID = "1"
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &DingTalkSource{DingTalkOptions: opts, client: opts.HTTPClient, now: opts.Now}
}

func (s *DingTalkSource) Kind() string { return domain.RBACSourceDingTalk }

func (s *DingTalkSource) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// dingtalkError is one API error, keeping the code so callers can classify it.
type dingtalkError struct {
	path    string
	code    int
	message string
	// denied marks a missing contact permission; its message is the hint.
	denied bool
}

func (e *dingtalkError) Error() string {
	if e.denied {
		return fmt.Sprintf("%s（%s）", e.message, e.path)
	}
	return fmt.Sprintf("钉钉接口 %s 返回错误 %d: %s", e.path, e.code, e.message)
}

func dingtalkNotFound(err error) bool {
	var apiErr *dingtalkError
	return errors.As(err, &apiErr) && apiErr.code == dingtalkCodeNotFound
}

// Fetch walks the department tree from the configured root and lists the
// members of every department. When the caller's context is cancelled, every
// error it returns says so: a cancelled fetch must never look like a complete
// organization, because applying it would deactivate the departments it never
// reached and revoke their access.
func (s *DingTalkSource) Fetch(ctx context.Context) (snapshot domain.RBACOrgSnapshot, err error) {
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("组织架构同步被中断（%w），本次不落库", err)
		}
	}()
	root, err := strconv.ParseInt(strings.TrimSpace(s.RootDepartmentID), 10, 64)
	if err != nil || root <= 0 {
		return snapshot, errors.New("钉钉根部门 ID 必须是正整数")
	}
	if strings.TrimSpace(s.AppKey) == "" || strings.TrimSpace(s.AppSecret) == "" {
		return snapshot, errors.New("尚未配置钉钉应用的 AppKey 或 AppSecret")
	}
	var rootOut struct {
		Name string `json:"name"`
	}
	if err := s.call(ctx, dingtalkPathDepartmentGet, map[string]any{"dept_id": root}, &rootOut); err != nil {
		if dingtalkNotFound(err) {
			return snapshot, fmt.Errorf("钉钉根部门 %d 不存在，请检查同步配置", root)
		}
		return snapshot, err
	}
	name := strings.TrimSpace(rootOut.Name)
	snapshot = domain.RBACOrgSnapshot{Source: domain.RBACSourceDingTalk, FetchedAt: s.clock()}
	snapshot.Departments = []domain.RBACDepartment{{
		ID: dingtalkDepartmentID(root), Source: domain.RBACSourceDingTalk, ExternalID: strconv.FormatInt(root, 10),
		Name: name, Path: name, Active: true,
	}}

	// Breadth first from the root. A department seen twice is a cycle or a
	// duplicate and is skipped.
	seen := map[string]bool{snapshot.Departments[0].ID: true}
	for queue := snapshot.Departments; len(queue) > 0; {
		parent := queue[0]
		queue = queue[1:]
		parentID, _ := strconv.ParseInt(parent.ExternalID, 10, 64)
		var children []struct {
			DeptID int64  `json:"dept_id"`
			Name   string `json:"name"`
		}
		if err := s.call(ctx, dingtalkPathDepartmentList, map[string]any{"dept_id": parentID}, &children); err != nil {
			if !dingtalkNotFound(err) {
				return domain.RBACOrgSnapshot{}, err
			}
			// Deleted since its parent was listed: it stays a leaf.
			continue
		}
		for order, child := range children {
			if child.DeptID <= 0 || seen[dingtalkDepartmentID(child.DeptID)] {
				continue
			}
			if len(snapshot.Departments) >= s.MaxDepartments {
				return domain.RBACOrgSnapshot{}, fmt.Errorf("%w：部门数达到 %d", ErrDingTalkLimit, s.MaxDepartments)
			}
			if parent.Depth+1 > s.MaxDepth {
				return domain.RBACOrgSnapshot{}, fmt.Errorf("%w：部门深度超过 %d", ErrDingTalkLimit, s.MaxDepth)
			}
			seen[dingtalkDepartmentID(child.DeptID)] = true
			childName := strings.TrimSpace(child.Name)
			department := domain.RBACDepartment{
				ID: dingtalkDepartmentID(child.DeptID), Source: domain.RBACSourceDingTalk, ExternalID: strconv.FormatInt(child.DeptID, 10),
				ParentID: parent.ID, Name: childName, Path: parent.Path + dingtalkPathPadding + childName,
				Depth: parent.Depth + 1, SortOrder: order, Active: true,
			}
			snapshot.Departments = append(snapshot.Departments, department)
			queue = append(queue, department)
		}
	}

	// Members are fetched per department by a few workers and stored by
	// department index, so the snapshot keeps the walk order whatever the
	// workers' timing.
	members, err := s.fetchMembers(ctx, snapshot.Departments)
	if err != nil {
		return domain.RBACOrgSnapshot{}, err
	}
	snapshot.Members = members
	return snapshot, nil
}

func (s *DingTalkSource) fetchMembers(parent context.Context, departments []domain.RBACDepartment) ([]domain.RBACMember, error) {
	// cancel stops the remaining workers as soon as one fails; the parent
	// context is checked separately, because only its cancellation means the
	// caller went away — the internal cancel is just early bail-out.
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	perDepartment := make([][]domain.RBACMember, len(departments))
	failures := make([]error, len(departments))
	var (
		wg      sync.WaitGroup
		next    atomic.Int64
		members atomic.Int64
	)
	workers := min(s.Concurrency, len(departments))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				index := int(next.Add(1)) - 1
				if index >= len(departments) {
					return
				}
				list, err := s.departmentMembers(ctx, departments[index])
				if err != nil {
					failures[index] = err
					cancel()
					return
				}
				perDepartment[index] = list
				if int(members.Add(int64(len(list)))) > s.MaxMembers {
					failures[index] = fmt.Errorf("%w：成员数超过 %d", ErrDingTalkLimit, s.MaxMembers)
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()
	// A cancellation of the caller's context (server shutdown, caller gave
	// up) has usually stopped some departments mid-fetch, so what was
	// collected is a truncation, not an organization. Returning it without
	// error would deactivate the departments it never reached and revoke
	// their access until the next successful sync. The internal cancel above
	// does not count: its reason is already in failures.
	if err := parent.Err(); err != nil {
		return nil, fmt.Errorf("组织架构同步被中断（%w），本次不落库", err)
	}
	// Report the first failure in walk order; a cancel makes later
	// departments fail with the context error, which is not the cause.
	for _, err := range failures {
		if err != nil && !errors.Is(err, context.Canceled) {
			return nil, err
		}
	}
	var out []domain.RBACMember
	for _, list := range perDepartment {
		out = append(out, list...)
	}
	return out, nil
}

// departmentMembers lists the direct members of one department, following the
// cursor until DingTalk reports no more pages. A department deleted since the
// walk has no members.
func (s *DingTalkSource) departmentMembers(ctx context.Context, department domain.RBACDepartment) ([]domain.RBACMember, error) {
	departmentID, _ := strconv.ParseInt(department.ExternalID, 10, 64)
	var out []domain.RBACMember
	seen := map[string]bool{}
	for cursor := int64(0); ; {
		var page struct {
			HasMore    bool  `json:"has_more"`
			NextCursor int64 `json:"next_cursor"`
			List       []struct {
				UserID string `json:"userid"`
				Name   string `json:"name"`
			} `json:"list"`
		}
		body := map[string]any{"dept_id": departmentID, "cursor": cursor, "size": s.PageSize}
		if err := s.call(ctx, dingtalkPathUserList, body, &page); err != nil {
			if dingtalkNotFound(err) {
				return nil, nil
			}
			return nil, err
		}
		for _, person := range page.List {
			userID := strings.TrimSpace(person.UserID)
			if userID == "" || seen[userID] {
				continue
			}
			seen[userID] = true
			out = append(out, domain.RBACMember{DepartmentID: department.ID, ExternalUserID: userID, Name: strings.TrimSpace(person.Name)})
		}
		if !page.HasMore {
			return out, nil
		}
		if page.NextCursor <= cursor {
			return nil, fmt.Errorf("钉钉接口 %s 的分页游标没有前进（cursor %d）", dingtalkPathUserList, cursor)
		}
		cursor = page.NextCursor
	}
}

func dingtalkDepartmentID(externalID int64) string {
	return domain.RBACSourceDingTalk + ":" + strconv.FormatInt(externalID, 10)
}

// accessToken returns the cached token, fetching a new one when it is
// missing, close to expiry, or forced by a caller that just saw it rejected.
func (s *DingTalkSource) accessToken(ctx context.Context, force bool) (string, error) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	if !force && s.token != "" && s.clock().Before(s.expiresAt) {
		return s.token, nil
	}
	var out struct {
		AccessToken string `json:"accessToken"`
		ExpireIn    int64  `json:"expireIn"`
		Code        string `json:"code"`
	}
	status, err := s.post(ctx, s.TokenURL, map[string]string{"appKey": s.AppKey, "appSecret": s.AppSecret}, &out)
	if err != nil {
		return "", fmt.Errorf("钉钉开放平台暂不可用: %w", err)
	}
	if status != http.StatusOK || strings.TrimSpace(out.AccessToken) == "" {
		code := out.Code
		if code == "" {
			code = strconv.Itoa(status)
		}
		if len(code) > 64 {
			code = code[:64]
		}
		return "", fmt.Errorf("钉钉拒绝了 AppKey 或 AppSecret（%s）", code)
	}
	// expireIn is the lifetime in seconds. When it is missing assume the
	// documented two hours; a token that expires earlier is refreshed on the
	// first rejected call.
	lifetime := time.Duration(out.ExpireIn) * time.Second
	if lifetime <= 0 {
		lifetime = 2 * time.Hour
	}
	s.token, s.expiresAt = strings.TrimSpace(out.AccessToken), s.clock().Add(lifetime-time.Minute)
	return s.token, nil
}

// call sends one contact API request. Transient failures (a busy or throttled
// API, HTTP 429 and 5xx, network errors) are retried up to
// dingtalkMaxAttempts times; a rejected token is refreshed once; every other
// error code is returned at once.
func (s *DingTalkSource) call(ctx context.Context, path string, body, out any) error {
	refreshed := false
	var last error
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > dingtalkMaxAttempts {
			return fmt.Errorf("钉钉接口 %s 重试 %d 次后仍失败: %w", path, dingtalkMaxAttempts, last)
		}
		if attempt > 1 {
			if err := dingtalkPause(ctx, s.RetryBackoff<<(attempt-2)); err != nil {
				return err
			}
		}
		token, err := s.accessToken(ctx, refreshed)
		if err != nil {
			return err
		}
		if err := s.throttle(ctx); err != nil {
			return err
		}
		var envelope struct {
			ErrCode int             `json:"errcode"`
			ErrMsg  string          `json:"errmsg"`
			Result  json.RawMessage `json:"result"`
		}
		status, err := s.post(ctx, s.APIBase+path+"?access_token="+token, body, &envelope)
		if err != nil {
			last = fmt.Errorf("钉钉接口 %s 请求失败: %w", path, err)
			continue
		}
		if envelope.ErrCode == 0 && (status == http.StatusTooManyRequests || status >= 500) {
			last = fmt.Errorf("钉钉接口 %s 返回 HTTP %d", path, status)
			continue
		}
		switch code := envelope.ErrCode; {
		case code == 0 && status < 400:
			if out != nil && len(envelope.Result) > 0 {
				if err := json.Unmarshal(envelope.Result, out); err != nil {
					return fmt.Errorf("钉钉接口 %s 的响应无法解析: %w", path, err)
				}
			}
			return nil
		case dingtalkTokenCodes[code] && !refreshed:
			refreshed = true
			continue
		case dingtalkTransientCodes[code]:
			last = &dingtalkError{path: path, code: code, message: envelope.ErrMsg}
			continue
		default:
			failure := &dingtalkError{path: path, code: code, message: envelope.ErrMsg}
			if code == 60011 || code == 88 {
				failure.denied, failure.message = true, fmt.Sprintf(dingtalkCodeDeniedHint, code)
			}
			return failure
		}
	}
}

// throttle keeps the adapter under one request every MinRequestInterval.
func (s *DingTalkSource) throttle(ctx context.Context) error {
	s.rateMu.Lock()
	now := s.clock()
	wait := time.Duration(0)
	if s.nextAt.After(now) {
		wait = s.nextAt.Sub(now)
		s.nextAt = s.nextAt.Add(s.MinRequestInterval)
	} else {
		s.nextAt = now.Add(s.MinRequestInterval)
	}
	s.rateMu.Unlock()
	return dingtalkPause(ctx, wait)
}

func (s *DingTalkSource) post(ctx context.Context, target string, body, out any) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", dingtalkUserAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, dingtalkMaxResponse))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && len(data) > 0 {
		_ = json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

func dingtalkPause(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
