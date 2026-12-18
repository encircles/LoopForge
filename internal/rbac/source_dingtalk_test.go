package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"agentflow/internal/domain"
)

// fakeDingTalk 是一个最小的假钉钉：根部门 1，下级 2、3；部门 2 有 150 人（跨两页）。
type fakeDingTalk struct {
	mu          sync.Mutex
	tokens      int
	token       string
	failNext    int   // 接下来一次调用返回这个 errcode
	failCode    int   // 不为 0 时每次调用都返回这个 errcode
	deletedDept int64 // 这个部门的成员查询返回 60003
	deletedSub  int64 // 这个部门的下级查询返回 60003
	deep        int64 // 不为 0 时每个不超过它的部门都有一个下级部门，形成一条链
	stuckCursor bool  // 成员分页永远报告还有下一页
	hangDept    int64 // 不为 0 时这个部门的成员查询挂住，直到请求的 context 被取消
	requests    []string
}

func (f *fakeDingTalk) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.tokens++
		f.token = fmt.Sprintf("t%d", f.tokens)
		token := f.token
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"accessToken":"` + token + `","expireIn":7200}`))
	})
	mux.HandleFunc("/topapi/v2/department/get", func(w http.ResponseWriter, r *http.Request) {
		f.reply(w, r, map[string]any{"dept_id": 1, "name": "示例公司", "parent_id": 0})
	})
	mux.HandleFunc("/topapi/v2/department/listsub", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DeptID int64 `json:"dept_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.DeptID == f.deletedSub {
			f.reply(w, r, nil, 60003)
			return
		}
		if f.deep > 0 && body.DeptID <= f.deep {
			f.reply(w, r, []map[string]any{{"dept_id": body.DeptID + 1, "name": fmt.Sprintf("部门%d", body.DeptID+1), "parent_id": body.DeptID}})
			return
		}
		if body.DeptID == 1 {
			f.reply(w, r, []map[string]any{{"dept_id": 2, "name": "平台组", "parent_id": 1}, {"dept_id": 3, "name": "财务部", "parent_id": 1}})
			return
		}
		f.reply(w, r, []map[string]any{})
	})
	mux.HandleFunc("/topapi/user/listsimple", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DeptID int64 `json:"dept_id"`
			Cursor int64 `json:"cursor"`
			Size   int   `json:"size"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.DeptID == f.deletedDept {
			f.reply(w, r, nil, 60003)
			return
		}
		if body.DeptID == f.hangDept {
			// 挂住，直到请求的 context 被取消：模拟服务关闭打断同步。
			<-r.Context().Done()
			return
		}
		total := 0
		if body.DeptID == 2 {
			total = 150
		}
		start := int(body.Cursor)
		end := start + body.Size
		if end > total {
			end = total
		}
		if f.stuckCursor {
			f.reply(w, r, map[string]any{"has_more": true, "next_cursor": 0, "list": []map[string]any{}})
			return
		}
		list := []map[string]any{}
		for i := start; i < end; i++ {
			list = append(list, map[string]any{"userid": fmt.Sprintf("u%03d", i), "name": fmt.Sprintf("成员%03d", i)})
		}
		f.reply(w, r, map[string]any{"has_more": end < total, "next_cursor": end, "list": list})
	})
	return mux
}

func (f *fakeDingTalk) reply(w http.ResponseWriter, r *http.Request, result any, errcode ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, fmt.Sprintf("%s %s", r.Method, r.URL.Path))
	if r.URL.Query().Get("access_token") == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	code, message := 0, "ok"
	if len(errcode) > 0 {
		code, message = errcode[0], "simulated"
	}
	if f.failNext != 0 {
		code, message = f.failNext, "系统繁忙"
		f.failNext = 0
	}
	if f.failCode != 0 {
		code, message = f.failCode, "系统繁忙"
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"errcode": code, "errmsg": message, "result": result})
}

func newFakeDingTalk(t *testing.T) (*fakeDingTalk, *DingTalkSource, *httptest.Server) {
	t.Helper()
	fake := &fakeDingTalk{}
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	source := NewDingTalkSource(DingTalkOptions{
		AppKey: "ding-test", AppSecret: "secret-test", APIBase: srv.URL, TokenURL: srv.URL + "/token",
		RetryBackoff: time.Millisecond,
	})
	return fake, source, srv
}

func TestDingTalkFetchBuildsSnapshot(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	snapshot, err := source.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if source.Kind() != "dingtalk" || snapshot.Source != "dingtalk" || len(snapshot.Departments) != 3 {
		t.Fatalf("kind/source/departments: %s %s %d", source.Kind(), snapshot.Source, len(snapshot.Departments))
	}
	byID := map[string]domain.RBACDepartment{}
	for _, dept := range snapshot.Departments {
		byID[dept.ID] = dept
	}
	root, platform := byID["dingtalk:1"], byID["dingtalk:2"]
	if root.ParentID != "" || root.Depth != 0 || root.Path != "示例公司" || !root.Active || root.Source != "dingtalk" || root.ExternalID != "1" {
		t.Fatalf("root: %+v", root)
	}
	if platform.ParentID != "dingtalk:1" || platform.Depth != 1 || platform.Path != "示例公司 / 平台组" || platform.SortOrder != 0 || platform.ExternalID != "2" {
		t.Fatalf("platform: %+v", platform)
	}
	if byID["dingtalk:3"].SortOrder != 1 {
		t.Fatalf("listsub order must become sort order: %+v", byID["dingtalk:3"])
	}
	if len(snapshot.Members) != 150 || snapshot.Members[0].DepartmentID != "dingtalk:2" || snapshot.Members[0].ExternalUserID != "u000" || snapshot.Members[149].Name != "成员149" {
		t.Fatalf("members: %d %+v", len(snapshot.Members), snapshot.Members[:2])
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	listsimple := 0
	for _, req := range fake.requests {
		if req == "POST /topapi/user/listsimple" {
			listsimple++
		}
	}
	if fake.tokens != 1 || listsimple != 4 { // 令牌只取一次；根部门、财务部各一页，平台组两页
		t.Fatalf("token fetched %d times, listsimple called %d times", fake.tokens, listsimple)
	}
}

func TestDingTalkFetchRetriesAndSkipsDeleted(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.deletedDept = 3
	fake.mu.Lock()
	fake.failNext = -1
	fake.mu.Unlock()
	snapshot, err := source.Fetch(context.Background())
	if err != nil {
		t.Fatalf("a transient error and a deleted department must not fail the sync: %v", err)
	}
	if len(snapshot.Departments) != 3 || len(snapshot.Members) != 150 {
		t.Fatalf("snapshot: %d departments, %d members", len(snapshot.Departments), len(snapshot.Members))
	}
}

func TestDingTalkFetchSkipsDepartmentDeletedDuringWalk(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.deletedSub = 3 // 遍历到财务部的下级时，它已被删除。
	snapshot, err := source.Fetch(context.Background())
	if err != nil {
		t.Fatalf("a department deleted during the walk must not fail the sync: %v", err)
	}
	if len(snapshot.Departments) != 3 {
		t.Fatalf("departments: %d", len(snapshot.Departments))
	}
}

func TestDingTalkFetchRefreshesAnInvalidToken(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.mu.Lock()
	fake.failNext = 40014 // 令牌失效：换一个令牌重试一次。
	fake.mu.Unlock()
	snapshot, err := source.Fetch(context.Background())
	if err != nil {
		t.Fatalf("an invalid token must be refreshed once: %v", err)
	}
	if fake.tokens != 2 || len(snapshot.Departments) != 3 {
		t.Fatalf("tokens %d, departments %d", fake.tokens, len(snapshot.Departments))
	}
}

func TestDingTalkFetchGivesUpAfterRetries(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.mu.Lock()
	fake.failCode = -1
	fake.mu.Unlock()
	if _, err := source.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "系统繁忙") {
		t.Fatalf("a persistently busy API must fail with its message: %v", err)
	}
}

func TestDingTalkFetchFailsOnPersistentError(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	source.MaxDepartments = 2
	if _, err := source.Fetch(context.Background()); !errors.Is(err, ErrDingTalkLimit) {
		t.Fatalf("three departments must exceed MaxDepartments=2: %v", err)
	}
	source.MaxDepartments, source.MaxMembers = 10, 100
	if _, err := source.Fetch(context.Background()); !errors.Is(err, ErrDingTalkLimit) {
		t.Fatalf("150 members must exceed MaxMembers=100: %v", err)
	}
	source.MaxMembers = 1000
	fake.mu.Lock()
	fake.failNext = 60011
	fake.mu.Unlock()
	// 60011 是权限不足：不重试，错误信息带上原始 errcode 和开通权限的指引。
	_, err := source.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "60011") || !strings.Contains(err.Error(), "权限") {
		t.Fatalf("a permission error must surface with its code and a hint: %v", err)
	}
}

func TestDingTalkFetchRejectsATreeDeeperThanTheLimit(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.deep, source.MaxDepth = 8, 4
	if _, err := source.Fetch(context.Background()); !errors.Is(err, ErrDingTalkLimit) {
		t.Fatalf("a chain deeper than MaxDepth=4 must be refused: %v", err)
	}
}

func TestDingTalkFetchRefusesAStuckCursor(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.stuckCursor = true
	if _, err := source.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "游标") {
		t.Fatalf("a cursor that never advances must fail instead of looping: %v", err)
	}
}

func TestDingTalkSourceThrottlesRequests(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	source.MinRequestInterval = 25 * time.Millisecond
	started := time.Now()
	if _, err := source.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	// 九次通讯录调用，每次至少间隔 25 毫秒；留出调度抖动的余量。
	if elapsed := time.Since(started); elapsed < 150*time.Millisecond {
		t.Fatalf("nine calls took %s; the request interval is not applied", elapsed)
	}
	_ = fake
}

// 服务关闭取消父 context 时，截断的快照必须以错误结束，绝不能无错落地——
// 否则快照里没有的部门会被停用，那些部门的授权到下一次成功同步前全部失效。
func TestDingTalkFetchFailsWhenTheParentContextIsCancelled(t *testing.T) {
	fake, source, _ := newFakeDingTalk(t)
	fake.hangDept = 3 // 财务部的成员查询挂住
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := source.Fetch(ctx)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond) // 根部门和平台组的成员拉完，财务部挂住
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled fetch must fail instead of returning a truncated snapshot")
		}
		// 包装错误用 %w 保住 context.Canceled 供程序判别；文字上必须说清这是中断、没有落库。
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "中断") || !strings.Contains(err.Error(), "不落库") {
			t.Fatalf("the error must say the sync was interrupted and nothing was applied: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Fetch did not return after the context was cancelled")
	}
}

func TestDingTalkFetchValidatesOptions(t *testing.T) {
	_, source, _ := newFakeDingTalk(t)
	source.RootDepartmentID = "root"
	if _, err := source.Fetch(context.Background()); err == nil {
		t.Fatal("a non-numeric root department id must be rejected")
	}
	source.RootDepartmentID = "1"
	source.AppSecret = ""
	if _, err := source.Fetch(context.Background()); err == nil {
		t.Fatal("a missing app secret must be rejected")
	}
	if source.Kind() != "dingtalk" {
		t.Fatal("kind")
	}
}
