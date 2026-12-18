package web

import (
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestRBACRenderFunctions(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	script := `
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const ctx={lfT:zh=>zh,escapeHTML:x=>String(x??'').replace(/[&<>'"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c])),api:async()=>{},toast:()=>{},afConfirm:async()=>false,afPrompt:async()=>null,state:{}};
ctx.window=ctx;vm.createContext(ctx);
vm.runInContext(fs.readFileSync('app/platform-rbac.js','utf8'),ctx);

assert.match(ctx.rbacNoticeHTML({enabled:false}),/AGENTFLOW_RBAC_ENABLED=true/);
assert.match(ctx.rbacNoticeHTML({enabled:true,authRequired:false}),/AGENTFLOW_AUTH_REQUIRED=true/);
assert.equal(ctx.rbacNoticeHTML({enabled:true,authRequired:true}),'');
assert.deepEqual([...ctx.rbacSectionsHTML('roles').matchAll(/data-rbac-section="(\w+)"/g)].map(m=>m[1]),['source','org','roles','projects']);
assert.match(ctx.rbacSectionsHTML('roles'),/data-rbac-section="roles"[^>]*class="[^"]*is-active/);
assert.doesNotMatch(ctx.rbacSectionsHTML('roles'),/data-rbac-section="org"[^>]*class="[^"]*is-active/);
assert.match(ctx.rbacPanelHTML(),/id="rbacShell"[\s\S]*id="rbacSectionBody"/);
assert.equal(ctx.rbacScopeLabel('dept_and_children'),'本人部门、上级部门及下级部门');
// vm 上下文里创建的数组原型不同，先展开到本上下文再严格比较。
assert.deepEqual([...ctx.rbacPermissionLabels(['project.write','platform.admin'])],['平台管理','项目可写']);

const depts=[
 {id:'dingtalk:1',parentId:'',name:'示例公司',path:'示例公司',depth:0,sortOrder:0,active:true,memberCount:3},
 {id:'dingtalk:4',parentId:'dingtalk:1',name:'财务部',path:'示例公司 / 财务部',depth:1,sortOrder:1,active:true,memberCount:2},
 {id:'dingtalk:2',parentId:'dingtalk:1',name:'研发<中心>',path:'示例公司 / 研发<中心>',depth:1,sortOrder:0,active:true,memberCount:5},
 {id:'dingtalk:9',parentId:'dingtalk:1',name:'已撤并',path:'示例公司 / 已撤并',depth:1,sortOrder:2,active:false,memberCount:0}];
assert.deepEqual([...ctx.rbacFlattenDepartments(depts)].map(d=>d.id),['dingtalk:1','dingtalk:2','dingtalk:4','dingtalk:9']);
assert.deepEqual([...ctx.rbacFlattenDepartments(depts)].map(d=>d.depth),[0,1,1,1],'depth is derived from the tree, not trusted from the server');
const tree=ctx.rbacDepartmentTreeHTML(depts,['dingtalk:9'],'roleDepartments');
assert.match(tree,/name="roleDepartments" value="dingtalk:1"/);
assert.match(tree,/&lt;中心&gt;/);assert.doesNotMatch(tree,/研发<中心>/);
assert.match(tree,/value="dingtalk:9"[^>]*disabled[^>]*checked|value="dingtalk:9"[^>]*checked[^>]*disabled/);
assert.match(tree,/is-inactive/);
assert.equal((tree.match(/<input/g)||[]).length,4,'every department has exactly one checkbox');

const status=s=>ctx.rbacSyncStatusHTML(s).replace(/<[^>]+>/g,'');
assert.match(status({status:''}),/还没有同步过/);
assert.match(status({status:'running'}),/同步中/);
assert.match(status({status:'success',lastFinishedAt:'2026-12-17T02:00:00Z',lastCounts:{departments:12,members:300,matched:298,unmatched:2}}),/成功[\s\S]*12[\s\S]*300[\s\S]*2/);
assert.match(status({status:'failed',lastError:'钉钉接口返回错误 60011'}),/失败[\s\S]*60011/);
assert.match(status({status:'interrupted'}),/中断/);

const source=ctx.rbacSourceHTML({kind:'dingtalk',configured:true,appKeyHint:'abcd',appSecretConfigured:true,rootDepartmentId:'1',matchBy:'login_name',intervalMinutes:60,status:'success',lastFinishedAt:'2026-12-17T02:00:00Z',lastCounts:{departments:12,members:300,matched:298,unmatched:2}});
assert.match(source,/abcd/);assert.match(source,/name="appSecret"[^>]*type="password"/);
assert.doesNotMatch(source,/type="password"[^>]*\svalue="[^"]/);
for(const interval of [0,30,60,360,1440])assert.match(source,new RegExp('<option value="'+interval+'"'));
assert.match(source,/value="60" selected|selected[^>]*value="60"/);
assert.match(source,/data-rbac-source-form/);assert.match(source,/data-rbac-sync/);
// 已配置的来源不能把 AppKey 整个回填：页面只知道末四位。
const unconfigured=ctx.rbacSourceHTML({configured:false,appKeyHint:'',appSecretConfigured:false,rootDepartmentId:'1',matchBy:'login_name',intervalMinutes:60,status:''});
assert.doesNotMatch(unconfigured,/data-rbac-sync disabled/,'the sync button stays available; the server explains when nothing is configured');

const org=ctx.rbacOrgHTML({departments:depts});
assert.match(org,/已撤并[\s\S]*is-inactive|is-inactive[\s\S]*已撤并/);
assert.match(org,/只读/);
assert.match(org,/5 人|5<\/span>|>5</,'each department shows its matched member count');
const unmatched=ctx.rbacUnmatchedHTML({items:[{externalUserId:'u-x',name:'<张三>',departments:[{id:'dingtalk:2',name:'研发<中心>'}]}],total:12});
assert.match(unmatched,/&lt;张三&gt;/);assert.match(unmatched,/data-rbac-bind="u-x"/);
assert.match(unmatched,/研发&lt;中心&gt;/);assert.match(unmatched,/共 12 人/);

const roles=[
 {id:'r1',name:'员工',description:'全公司',permissions:['project.read'],dataScope:'dept',departments:[{id:'dingtalk:1',name:'示例公司',path:'示例公司'}],users:[{id:1,loginName:'alice',chineseName:'Alice'}]},
 {id:'r2',name:'<运维>',description:'',permissions:['platform.admin'],dataScope:'all',departments:[],users:[]}];
const list=ctx.rbacRoleListHTML(roles);
assert.match(list,/项目只读/);assert.match(list,/本人部门及上级部门/);assert.match(list,/平台管理/);assert.match(list,/全部项目/);
assert.match(list,/&lt;运维&gt;/);assert.doesNotMatch(list,/<运维>/);
assert.match(list,/alice/);
for(const id of ['r1','r2']){assert.match(list,new RegExp('data-rbac-edit="'+id+'"'));assert.match(list,new RegExp('data-rbac-delete="'+id+'"'));}
assert.match(ctx.rbacRoleListHTML([]),/data-rbac-new/);
const form=ctx.rbacRoleFormHTML({id:'r1',name:'员工',description:'',permissions:['project.read'],dataScope:'dept',departmentIds:['dingtalk:1'],userLogins:['alice']},depts);
assert.match(form,/name="roleName"[^>]*value="员工"/);
assert.match(form,/name="rolePermissions" value="project.read"[^>]*checked|checked[^>]*name="rolePermissions" value="project.read"/);
assert.doesNotMatch(form,/name="rolePermissions" value="project.write"[^>]*checked|checked[^>]*name="rolePermissions" value="project.write"/);
assert.match(form,/name="roleUsers"[^>]*value="alice"/);
assert.match(form,/data-rbac-role-save/);assert.match(form,/data-rbac-role-cancel/);
// 一张表单里三个权限复选框、三个范围单选，名称各自固定。
assert.equal((form.match(/name="rolePermissions"/g)||[]).length,3);
assert.equal((form.match(/name="roleScope"/g)||[]).length,3);

const projects=[
 {id:'p1',key:'P1',name:'核心服务',open:false,memberCount:3,departments:[{id:'dingtalk:2',name:'研发<中心>',path:'示例公司 / 研发<中心>'}]},
 {id:'open',key:'OPEN',name:'共享',open:true,memberCount:0,departments:[]}];
const scope=ctx.rbacProjectScopeHTML(projects);
assert.match(scope,/全员可见/);assert.match(scope,/研发&lt;中心&gt;/);
assert.match(scope,/data-rbac-project-edit="p1"/);assert.match(scope,/未挂载部门|尚未挂载/);
const editor=ctx.rbacProjectDepartmentEditorHTML(projects[0],depts);
assert.match(editor,/name="projectDepartments" value="dingtalk:2"[^>]*checked|checked[^>]*name="projectDepartments" value="dingtalk:2"/);
assert.doesNotMatch(editor,/name="projectDepartments" value="dingtalk:1"[^>]*checked|checked[^>]*name="projectDepartments" value="dingtalk:1"/);
assert.match(editor,/data-rbac-project-save="p1"/);assert.match(editor,/data-rbac-project-cancel/);`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("rbac render: %v %s", err, out)
	}
}

func TestRBACAssetsUseSharedTokens(t *testing.T) {
	css, err := os.ReadFile("app/rbac.css")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`--hui-[a-z0-9-]+\s*:`).Find(css); m != nil {
		t.Fatalf("app/rbac.css declares %q; --hui-* tokens are declared only in app/harness-ui.css", m)
	}
	for _, want := range []string{".rbac-shell", ".rbac-tree-row", ".rbac-chip", "var(--hui-border)", "var(--hui-text)", "var(--hui-surface)", "var(--hui-soft)"} {
		if !strings.Contains(string(css), want) {
			t.Errorf("app/rbac.css is missing %q", want)
		}
	}
	if m := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`).Find(css); m != nil {
		t.Errorf("app/rbac.css hard-codes the color %q; use the shared --hui-* tokens", m)
	}
}

// 提交给接口的数据怎么拼：留空的凭据不发送，停用的部门不提交，登录名按逗号和空白拆分。
func TestRBACPayloadHelpers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	script := `
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const ctx={lfT:zh=>zh,escapeHTML:x=>String(x??''),api:async()=>{},toast:()=>{},afConfirm:async()=>false,afPrompt:async()=>null,state:{}};
ctx.window=ctx;vm.createContext(ctx);
vm.runInContext(fs.readFileSync('app/platform-rbac.js','utf8'),ctx);
assert.equal(typeof ctx.loadPlatformRbac,'function');

const payload=ctx.rbacSourcePayload({appKey:'  ding-demo ',appSecret:'',rootDepartmentId:' 2 ',matchBy:'staff_id',intervalMinutes:'30'});
assert.deepEqual({...payload},{appKey:'ding-demo',rootDepartmentId:'2',matchBy:'staff_id',intervalMinutes:30},'an empty secret is not sent, so the server keeps the stored one');
const kept=ctx.rbacSourcePayload({appKey:'',appSecret:' s3cret ',rootDepartmentId:'1',matchBy:'login_name',intervalMinutes:'0'});
assert.deepEqual({...kept},{appSecret:'s3cret',rootDepartmentId:'1',matchBy:'login_name',intervalMinutes:0},'an empty app key keeps the stored one and 0 stays a number');
const none=ctx.rbacSourcePayload({appKey:'',appSecret:'',rootDepartmentId:'',matchBy:'login_name',intervalMinutes:'60'});
assert.deepEqual({...none},{rootDepartmentId:'',matchBy:'login_name',intervalMinutes:60});

const checked=ctx.rbacCheckedValues([{value:'dingtalk:1',checked:true},{value:'dingtalk:9',checked:true,disabled:true},{value:'dingtalk:3',checked:false},{value:'dingtalk:3',checked:true},{value:'dingtalk:1',checked:true}]);
assert.deepEqual([...checked],['dingtalk:1','dingtalk:3'],'disabled (inactive) and unchecked departments are left out and duplicates collapse');
assert.deepEqual([...ctx.rbacCheckedValues([])],[]);

assert.deepEqual([...ctx.rbacParseLogins(' alice, bob，carol;dan\n erin alice ')],['alice','bob','carol','dan','erin']);
assert.deepEqual([...ctx.rbacParseLogins('')],[]);

assert.deepEqual([...ctx.rbacImpliedPermissions('project.write')],['project.read']);
assert.deepEqual([...ctx.rbacImpliedPermissions('platform.admin')],['project.read','project.write']);
assert.deepEqual([...ctx.rbacImpliedPermissions('project.read')],[]);

const role=ctx.rbacRolePayload({name:'  员工 ',description:' 全公司 ',permissions:['project.write','project.read'],scope:'dept',departmentIds:['dingtalk:1'],users:' alice, bob '});
assert.equal(JSON.stringify(role),JSON.stringify({name:'员工',description:'全公司',permissions:['project.write','project.read'],dataScope:'dept',departmentIds:['dingtalk:1'],userLogins:['alice','bob']}));`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("rbac payloads: %v %s", err, out)
	}
}

// 平台管理多一个「组织与权限」分区，页面加载它的脚本和样式。
func TestPlatformPanelWiresRBACTab(t *testing.T) {
	workbench, err := os.ReadFile("app/workbench.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"{id:'rbac',zh:'组织与权限',en:'Organization & roles'}",
		"platformTabPanel('rbac',tab,rbacPanelHTML())",
		"loadPlatformRbac(host);",
	} {
		if !strings.Contains(string(workbench), want) {
			t.Errorf("app/workbench.js is missing %q", want)
		}
	}
	html, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(html)
	script, workbenchAt := strings.Index(page, `/app/platform-rbac.js`), strings.Index(page, `/app/workbench.js`)
	if script < 0 || workbenchAt < 0 || script > workbenchAt {
		t.Fatalf("index.html must load /app/platform-rbac.js before /app/workbench.js (script=%d workbench=%d)", script, workbenchAt)
	}
	var links []string
	for _, m := range regexp.MustCompile(`<link rel="stylesheet" href="([^"?]+)`).FindAllStringSubmatch(page, -1) {
		links = append(links, m[1])
	}
	sharedAt, cssAt := slices.Index(links, "/app/harness-ui.css"), slices.Index(links, "/app/rbac.css")
	if sharedAt < 0 || cssAt < 0 || cssAt < sharedAt {
		t.Fatalf("/app/rbac.css must load after /app/harness-ui.css, got %v", links)
	}
}
