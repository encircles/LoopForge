package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agentflow/internal/domain"
	"agentflow/internal/repo"

	"github.com/gin-gonic/gin"
)

// 进化工作台、定时任务、IM 机器人各自有一份影子成员判断；它们也必须尊重
// RBAC 授予，否则 RBAC 只读用户能进项目却进不了进化页，可写用户在 IM 里被拒。

func rbacShadowStore(t *testing.T) *repo.Store {
	t.Helper()
	s, err := repo.OpenTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func rbacGinContext(u domain.User) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	c.Request = req.WithContext(context.WithValue(req.Context(), requestUserContextKey{}, domainUserToAuth(u)))
	return c
}

func rbacRequest(u domain.User) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	return req.WithContext(context.WithValue(req.Context(), requestUserContextKey{}, domainUserToAuth(u)))
}

func TestEvolutionReaderFollowsRBACRead(t *testing.T) {
	t.Setenv("AGENTFLOW_AUTH_REQUIRED", "true")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	h := &evolutionHandlers{deps: &deps{repo: rbacShadowStore(t)}}
	if err := h.repo.PutUser(domain.User{LoginName: "evo-reader"}); err != nil {
		t.Fatal(err)
	}
	reader, _ := h.repo.UserByLoginName("evo-reader")
	if err := h.repo.PutProject(domain.Project{ID: "evo-p", Name: "Evo", OwnerID: 1}); err != nil {
		t.Fatal(err)
	}
	if h.requireProjectReader(rbacGinContext(reader), "evo-p") {
		t.Fatal("a non-member must be refused while RBAC is off")
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	grantRBAC(t, h.repo, rbacOrg, []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "evo-reader"}},
		domain.RBACRole{Name: "员工", Permissions: []string{domain.RBACPermProjectRead}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:3"}},
		map[string][]string{"evo-p": {"dingtalk:3"}})
	if !h.requireProjectReader(rbacGinContext(reader), "evo-p") {
		t.Fatal("an RBAC reader must reach the evolution workbench")
	}
}

func TestScheduleProjectAllowedFollowsRBAC(t *testing.T) {
	t.Setenv("AGENTFLOW_AUTH_REQUIRED", "true")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	h := &scheduleHandlers{deps: &deps{repo: rbacShadowStore(t)}}
	if err := h.repo.PutUser(domain.User{LoginName: "sched-writer"}); err != nil {
		t.Fatal(err)
	}
	writer, _ := h.repo.UserByLoginName("sched-writer")
	if err := h.repo.PutProject(domain.Project{ID: "sched-p", Name: "Sched", OwnerID: 1}); err != nil {
		t.Fatal(err)
	}
	if h.scheduleProjectAllowed(rbacRequest(writer), "sched-p", true) {
		t.Fatal("a non-member must be refused while RBAC is off")
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	grantRBAC(t, h.repo, rbacOrg, []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "sched-writer"}},
		domain.RBACRole{Name: "维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:3"}},
		map[string][]string{"sched-p": {"dingtalk:3"}})
	if !h.scheduleProjectAllowed(rbacRequest(writer), "sched-p", true) {
		t.Fatal("an RBAC writer must manage the project's schedule jobs")
	}
	if !h.scheduleProjectAllowed(rbacRequest(writer), "sched-p", false) {
		t.Fatal("an RBAC writer must also read the project's schedule jobs")
	}
}

// botExecutionUser 的项目门槛走 RBAC 可写：绑定的 IM 用户凭部门权限也能对话。
func TestBotExecutionUserFollowsRBACWrite(t *testing.T) {
	t.Setenv("AGENTFLOW_AUTH_REQUIRED", "true")
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "false")
	h := &assistantHandlers{deps: &deps{repo: rbacShadowStore(t)}}
	if err := h.repo.PutUser(domain.User{LoginName: "bot-user"}); err != nil {
		t.Fatal(err)
	}
	botUser, _ := h.repo.UserByLoginName("bot-user")
	if err := h.repo.PutProject(domain.Project{ID: "bot-p", Name: "Bot", OwnerID: 1}); err != nil {
		t.Fatal(err)
	}
	bot := domain.NotificationBot{ID: "bot-rbac", BotID: "bot-rbac", ProjectID: "bot-p", Enabled: true, InteractionEnabled: true, Channel: domain.BotChannelDingTalk}
	if err := h.repo.SaveNotificationBot(bot, "secret"); err != nil {
		t.Fatal(err)
	}
	// 绑定行按 BotMessageID(身份范围, 发送者) 为主键直插，跳过两阶段确认流程。
	binding := domain.BotUserBinding{
		ID: repo.BotMessageID(bot.IdentityScope(), "sender-rbac"), BotID: bot.IdentityScope(),
		ConfigID: bot.ID, Channel: domain.BotChannelDingTalk, UserID: botUser.ID,
		SenderID: "sender-rbac", CreatedAt: time.Now().UTC(),
	}
	if err := h.repo.DB.Create(&binding).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := h.botExecutionUser(bot, "sender-rbac"); err == nil {
		t.Fatal("a non-member must be refused while RBAC is off")
	}
	t.Setenv("AGENTFLOW_RBAC_ENABLED", "true")
	grantRBAC(t, h.repo, rbacOrg, []domain.RBACMember{{DepartmentID: "dingtalk:3", ExternalUserID: "bot-user"}},
		domain.RBACRole{Name: "维护", Permissions: []string{domain.RBACPermProjectWrite}, DataScope: domain.RBACScopeDept, DepartmentIDs: []string{"dingtalk:3"}},
		map[string][]string{"bot-p": {"dingtalk:3"}})
	if _, err := h.botExecutionUser(bot, "sender-rbac"); err != nil {
		t.Fatalf("an RBAC writer must talk through the bot: %v", err)
	}
}
