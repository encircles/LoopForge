package rbac

import (
	"bufio"
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/repo"
)

// scripts/mock-dingtalk.mjs 是一个本地假钉钉：真实适配器 + 真实同步器对着它
// 跑完整同步，落到测试库里。没有 node 就跳过。示例组织：示例公司 → 研发中心
// （平台组 120 人、测试组）、财务部、市场部，共 6 个部门 125 人；平台组故意
// 超过一页（100 人）以验证分页；成员 demo-owner 与测试库预置账号同登录名。
func TestSyncFromMockDingTalkServer(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	script := filepath.Join("..", "..", "scripts", "mock-dingtalk.mjs")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("mock server script missing: %v", err)
	}
	cmd := exec.Command(node, script, "--port", "0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	// 从 stdout 读监听地址（--port 0 时由系统分配）。
	port := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			if marker := "listening on 127.0.0.1:"; strings.Contains(line, marker) {
				port <- strings.TrimSpace(line[strings.LastIndex(line, ":")+1:])
				return
			}
		}
	}()
	var base string
	select {
	case p := <-port:
		base = "http://127.0.0.1:" + p
	case <-time.After(10 * time.Second):
		t.Fatal("the mock server did not report its port within 10s")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the mock server never became healthy at %s", base+"/healthz")
		}
		time.Sleep(50 * time.Millisecond)
	}

	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.SaveSyncSource(domain.RBACSyncSource{Kind: domain.RBACSourceDingTalk, AppKey: "mock-app", RootDepartmentID: "1", IntervalMinutes: 60}, "mock-secret"); err != nil {
		t.Fatal(err)
	}
	syncer := NewSyncer(s)
	syncer.newSource = func(kind, appKey, appSecret, root string) (Source, error) {
		return NewDingTalkSource(DingTalkOptions{
			AppKey: appKey, AppSecret: appSecret, RootDepartmentID: root,
			APIBase: base, TokenURL: base + "/v1.0/oauth2/accessToken",
			MinRequestInterval: time.Millisecond,
		}), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := syncer.Sync(ctx); err != nil {
		t.Fatalf("sync from the mock failed: %v", err)
	}
	view, err := s.SyncSource()
	if err != nil || view.Status != domain.RBACSyncStatusSuccess {
		t.Fatalf("sync status = %+v %v", view, err)
	}
	// 6 个部门、125 人；只有 demo-owner 匹配到测试库的预置账号。
	if view.LastCounts != (domain.RBACSyncCounts{Departments: 6, Members: 125, Matched: 1, Unmatched: 124}) {
		t.Fatalf("first sync counts = %+v", view.LastCounts)
	}
	snap, ok := s.Snapshot()
	if !ok || len(snap.Departments) != 6 {
		t.Fatalf("snapshot ok=%v with %d departments", ok, len(snap.Departments))
	}
	byID := map[string]domain.RBACDepartment{}
	for _, department := range snap.Departments {
		byID[department.ID] = department
	}
	platform := byID["dingtalk:3"]
	if platform.Name != "平台组" || platform.Path != "示例公司 / 研发中心 / 平台组" || platform.Depth != 2 {
		t.Fatalf("平台组 = %+v", platform)
	}
	if byID["dingtalk:5"].Name != "财务部" || byID["dingtalk:5"].ParentID != "dingtalk:1" {
		t.Fatalf("财务部 = %+v", byID["dingtalk:5"])
	}

	// 第二次同步幂等：人数、部门、匹配数都不变。
	if err := syncer.Sync(ctx); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if view, _ = s.SyncSource(); view.LastCounts != (domain.RBACSyncCounts{Departments: 6, Members: 125, Matched: 1, Unmatched: 124}) {
		t.Fatalf("second sync counts = %+v", view.LastCounts)
	}
}
