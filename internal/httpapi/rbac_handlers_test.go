package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentflow/internal/domain"
)

func (f *rbacHTTP) SyncStatus() domain.RBACSyncSource {
	f.t.Helper()
	view, err := f.s.SyncSource()
	if err != nil {
		f.t.Fatal(err)
	}
	return view
}

func rbacJSONMap(t *testing.T, value any) map[string]any {
	t.Helper()
	m, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected an object, got %#v", value)
	}
	return m
}

func rbacJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func rbacJSONArray(t *testing.T, rec *httptest.ResponseRecorder) []any {
	t.Helper()
	var out []any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

// rbacFakeDingTalk 是最小的假钉钉：根部门一个，成员一人。
func rbacFakeDingTalk(t *testing.T) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"accessToken":"t1","expireIn":7200}`))
	})
	mux.HandleFunc("/topapi/v2/department/get", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":0,"result":{"dept_id":1,"name":"示例公司"}}`))
	})
	mux.HandleFunc("/topapi/v2/department/listsub", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"errcode":0,"result":[]}`)) })
	mux.HandleFunc("/topapi/user/listsimple", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":0,"result":{"has_more":false,"next_cursor":0,"list":[{"userid":"alice","name":"Alice"}]}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("AGENTFLOW_RBAC_DINGTALK_API_BASE", srv.URL)
	t.Setenv("AGENTFLOW_RBAC_DINGTALK_TOKEN_URL", srv.URL+"/token")
}

func TestRBACStateAndSourceHandlers(t *testing.T) {
	f := newRBACHTTP(t, "admin", "alice")
	if code := f.call("alice", http.MethodGet, "/api/rbac/state", "").Code; code != http.StatusForbidden {
		t.Fatalf("a non-admin must be refused: %d", code)
	}
	before := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/state", ""))
	if before["enabled"] != true || before["authRequired"] != true || rbacJSONMap(t, before["source"])["configured"] != false {
		t.Fatalf("state before configuration = %v", before)
	}
	if w := f.call("admin", http.MethodPost, "/api/rbac/sync", ""); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "rbac_source_missing") {
		t.Fatalf("sync without a source: %d %s", w.Code, w.Body.String())
	}
	saved := f.call("admin", http.MethodPut, "/api/rbac/source", `{"appKey":"ding-demo","appSecret":"secret-demo","matchBy":"staff_id","intervalMinutes":30}`)
	if body := saved.Body.String(); saved.Code != http.StatusOK || strings.Contains(body, "secret-demo") ||
		!strings.Contains(body, `"appKeyHint":"demo"`) || !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"matchBy":"staff_id"`) {
		t.Fatalf("save source: %d %s", saved.Code, body)
	}
	// 响应里不出现完整的 AppKey，也没有 Secret。
	if body := saved.Body.String(); strings.Contains(body, "ding-demo") || strings.Contains(body, "secret-demo") {
		t.Fatalf("the response must not reveal the app key or the secret: %s", body)
	}
	// 不传间隔时保留已存的 30；显式传 0 表示仅手动同步。
	if body := f.call("admin", http.MethodPut, "/api/rbac/source", `{"appKey":"ding-demo"}`).Body.String(); !strings.Contains(body, `"intervalMinutes":30`) {
		t.Fatalf("an omitted interval keeps the stored one: %s", body)
	}
	if body := f.call("admin", http.MethodPut, "/api/rbac/source", `{"intervalMinutes":0}`).Body.String(); !strings.Contains(body, `"intervalMinutes":0`) || !strings.Contains(body, `"matchBy":"staff_id"`) {
		t.Fatalf("an explicit 0 means manual only and other settings are kept: %s", body)
	}
	for _, bad := range []string{
		`{"appKey":"ding-demo","appSecret":"s","intervalMinutes":15}`,
		`{"appKey":"ding-demo","appSecret":"s","matchBy":"email"}`,
		`{"appKey":"ding-demo","appSecret":"s","rootDepartmentId":"root"}`,
	} {
		if code := f.call("admin", http.MethodPut, "/api/rbac/source", bad).Code; code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", bad, code)
		}
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	if view := rbacJSON(t, f.call("admin", http.MethodGet, "/api/rbac/state", "")); view["enabled"] != false {
		t.Fatalf("state while disabled = %v", view)
	}
	if w := f.call("admin", http.MethodPut, "/api/rbac/source", `{"appKey":"a","appSecret":"b"}`); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "rbac_disabled") {
		t.Fatalf("source while disabled: %d %s", w.Code, w.Body.String())
	}
}

func TestRBACSourceWithoutKeyringIs503(t *testing.T) {
	f := newRBACHTTP(t, "admin")
	f.s.SetCredentialKeyring(nil)
	w := f.call("admin", http.MethodPut, "/api/rbac/source", `{"appKey":"ding-demo","appSecret":"secret-demo"}`)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "credential_key_missing") {
		t.Fatalf("saving a secret without a keyring: %d %s", w.Code, w.Body.String())
	}
}

func TestRBACSyncHandler(t *testing.T) {
	f := newRBACHTTP(t, "admin", "alice")
	rbacFakeDingTalk(t)
	f.call("admin", http.MethodPut, "/api/rbac/source", `{"appKey":"ding-demo","appSecret":"secret-demo"}`)
	now := time.Now().UTC()
	if ok, _ := f.s.AcquireSyncLease("other-replica", now, now.Add(time.Minute)); !ok {
		t.Fatal("lease")
	}
	if w := f.call("admin", http.MethodPost, "/api/rbac/sync", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "rbac_sync_running") {
		t.Fatalf("sync while another replica syncs: %d %s", w.Code, w.Body.String())
	}
	if err := f.s.FinishSync("other-replica", now, domain.RBACSyncStatusFailed, "", domain.RBACSyncCounts{}); err != nil {
		t.Fatal(err)
	}
	if code := f.call("alice", http.MethodPost, "/api/rbac/sync", "").Code; code != http.StatusForbidden {
		t.Fatalf("a non-admin must not start a sync: %d", code)
	}
	if w := f.call("admin", http.MethodPost, "/api/rbac/sync", ""); w.Code != http.StatusAccepted {
		t.Fatalf("sync: %d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for view := f.SyncStatus(); view.Status != domain.RBACSyncStatusSuccess; view = f.SyncStatus() {
		if time.Now().After(deadline) {
			t.Fatalf("the background sync did not finish: %+v", view)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if snap, ok := f.s.Snapshot(); !ok || len(snap.Departments) != 1 {
		t.Fatalf("the synced organization did not reach the snapshot: ok=%v", ok)
	}
}
