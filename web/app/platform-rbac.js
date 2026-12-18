// 平台管理 → 组织与权限。
//
// 组织架构从钉钉同步，只读；项目挂在部门上；角色决定谁能看到哪些项目、能做什么。
// 接口都在 /api/rbac 下，只有平台管理员可用。这里的函数只负责把数据渲染成 HTML，
// 不发请求；加载和交互在文件末尾的 loadPlatformRbac。
const RBAC_ENDPOINT='/api/rbac';
const RBAC_SECTIONS=[
  {id:'source',zh:'同步设置',en:'Sync'},
  {id:'org',zh:'组织架构',en:'Organization'},
  {id:'roles',zh:'角色',en:'Roles'},
  {id:'projects',zh:'项目范围',en:'Projects'},
];
const RBAC_PERMISSIONS=[
  {id:'platform.admin',zh:'平台管理',en:'Platform admin'},
  {id:'project.read',zh:'项目只读',en:'Project read'},
  {id:'project.write',zh:'项目可写',en:'Project write'},
];
// 顺序即下拉框里的顺序：挂在越靠上的范围越大。
const RBAC_SCOPES=[
  {id:'all',zh:'全部项目',en:'All projects'},
  {id:'dept',zh:'本人部门及上级部门',en:'Own department and its parents'},
  {id:'dept_and_children',zh:'本人部门、上级部门及下级部门',en:'Own department, its parents and sub-departments'},
];
const RBAC_INTERVALS=[
  {minutes:0,zh:'仅手动同步',en:'Manual only'},
  {minutes:30,zh:'每 30 分钟',en:'Every 30 minutes'},
  {minutes:60,zh:'每小时',en:'Every hour'},
  {minutes:360,zh:'每 6 小时',en:'Every 6 hours'},
  {minutes:1440,zh:'每天',en:'Every day'},
];
const RBAC_MATCH_MODES=[
  {id:'login_name',zh:'按登录名（钉钉 userid 与平台登录名相同）',en:'By login name (the DingTalk userid equals the platform login)'},
  {id:'staff_id',zh:'按工号（钉钉 userid 与平台账号的工号相同）',en:'By staff id (the DingTalk userid equals the staff id)'},
];
const RBAC_ICON_SEARCH='<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>';
// 分区与指标用的 16px 线性图标，和平台其余部分的 SVG 图标同一风格。
const RBAC_ICONS={
  sync:'<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
  org:'<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
  roles:'<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  projects:'<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
  folder:'<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
  userCheck:'<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/><path d="m17 11 2 2 4-4"/></svg>',
  userWarn:'<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/><path d="M17 11l4 4M21 11l-4 4"/></svg>',
  shield:'<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  building:'<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 8h.01M15 8h.01M9 12h.01M15 12h.01M9 16h.01M15 16h.01"/></svg>',
  permAdmin:'<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  permWrite:'<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>',
  permRead:'<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>',
};
// 每个权限的展示图标，权限选择卡片和角色卡片共用。
const RBAC_PERMISSION_ICONS={
  'platform.admin':RBAC_ICONS.permAdmin,
  'project.write':RBAC_ICONS.permWrite,
  'project.read':RBAC_ICONS.permRead,
};
const rbacUI={section:'source',state:null,org:null,roles:null,projects:null,editingRole:null,editingProject:null,unmatched:null,unmatchedQuery:'',timer:null};

// 开关没打开，或者平台没开登录时，整个分区只显示这一段说明。
function rbacNoticeHTML(state){
  if(!state||!state.enabled){
    return `<section class="platform-admin-main-card"><div class="platform-note is-warn">${lfT(
      '组织与权限还没有启用。请给服务设置环境变量 AGENTFLOW_RBAC_ENABLED=true 并重启。启用不会改变任何人的现有访问。',
      'Organization RBAC is off. Set AGENTFLOW_RBAC_ENABLED=true on the server and restart it. Turning it on never removes anyone’s existing access.',
    )}</div></section>`;
  }
  if(state.authRequired===false){
    return `<section class="platform-admin-main-card"><div class="platform-note is-warn">${lfT(
      '组织与权限需要先开启登录：请给服务设置环境变量 AGENTFLOW_AUTH_REQUIRED=true 并重启。没有登录就没有身份，权限无从生效。',
      'Organization RBAC needs sign-in first. Set AGENTFLOW_AUTH_REQUIRED=true on the server and restart it. Without sign-in there is no identity to grant access to.',
    )}</div></section>`;
  }
  return '';
}

function rbacSectionsHTML(active){
  return `<div class="rbac-sections" role="tablist" aria-label="${lfT('组织与权限分区','Organization & roles sections')}">${RBAC_SECTIONS.map(section=>{
    const on=section.id===active;
    return `<button type="button" role="tab" data-rbac-section="${section.id}" aria-selected="${on}" class="rbac-section${on?' is-active':''}">${RBAC_ICONS[section.id]||''}<span>${lfT(section.zh,section.en)}</span></button>`;
  }).join('')}</div>`;
}

function rbacPanelHTML(){
  return `<div class="rbac-shell" id="rbacShell">${rbacSectionsHTML(rbacUI.section)}<div class="rbac-section-body" id="rbacSectionBody"></div></div>`;
}

function rbacScopeLabel(scope){
  const item=RBAC_SCOPES.find(s=>s.id===scope);
  // 未知取值转义后原样显示，方便发现数据异常。
  return item?lfT(item.zh,item.en):escapeHTML(String(scope||''));
}

// 按目录顺序返回权限名称；「项目可写」已包含「项目只读」，所以列表里两者并列显示。
function rbacPermissionLabels(permissions){
  return RBAC_PERMISSIONS.filter(p=>(permissions||[]).includes(p.id)).map(p=>lfT(p.zh,p.en));
}

function rbacFormatTime(value){
  const date=new Date(value);
  if(Number.isNaN(date.getTime()))return String(value||'');
  const pad=n=>String(n).padStart(2,'0');
  return `${date.getFullYear()}-${pad(date.getMonth()+1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

// 父在子前，同级按排序号再按名称。depth 按树重新计算，不直接相信服务端给的值；
// 父部门不在列表里的按根部门处理，环状引用不会死循环。
function rbacFlattenDepartments(departments){
  const list=(departments||[]).map(d=>({...d}));
  const known=new Set(list.map(d=>d.id));
  const byParent=new Map();
  const roots=[];
  list.forEach(d=>{
    const parent=d.parentId&&known.has(d.parentId)?d.parentId:'';
    if(parent){
      if(!byParent.has(parent))byParent.set(parent,[]);
      byParent.get(parent).push(d);
    }else{
      roots.push(d);
    }
  });
  const byOrder=(a,b)=>(Number(a.sortOrder)||0)-(Number(b.sortOrder)||0)||String(a.name||'').localeCompare(String(b.name||''),'zh-Hans-CN');
  const out=[];
  const seen=new Set();
  const walk=(siblings,depth)=>{
    siblings.sort(byOrder);
    siblings.forEach(d=>{
      if(seen.has(d.id))return;
      seen.add(d.id);
      d.depth=depth;
      out.push(d);
      walk(byParent.get(d.id)||[],depth+1);
    });
  };
  walk(roots,0);
  return out;
}

// 部门勾选树。已停用的部门显示为选中且不可改，让管理员看见它、又在保存时把它去掉。
function rbacDepartmentTreeHTML(departments,selectedIds,name){
  const selected=new Set(selectedIds||[]);
  return rbacFlattenDepartments(departments).map(d=>{
    const inactive=d.active===false;
    return `<label class="rbac-tree-row${inactive?' is-inactive':''}" style="padding-left:${8+d.depth*18}px">`+
      `<input type="checkbox" name="${escapeHTML(name)}" value="${escapeHTML(d.id)}"${selected.has(d.id)?' checked':''}${inactive?' disabled':''}>`+
      `<span class="rbac-tree-name">${escapeHTML(d.name)}</span>`+
      (inactive?`<span class="hui-badge" data-size="sm" data-tone="muted">${lfT('已停用','Inactive')}</span>`:'')+
      `</label>`;
  }).join('');
}

function rbacSyncStatusHTML(source){
  source=source||{};
  const tone={success:'success',running:'accent',failed:'error',interrupted:'warn'}[source.status]||'muted';
  const text={
    running:lfT('同步中','Syncing'),
    success:lfT('上次同步成功','Last sync succeeded'),
    failed:lfT('上次同步失败','Last sync failed'),
    interrupted:lfT('上次同步中断','The last sync was interrupted'),
  }[source.status]||lfT('还没有同步过','Never synced');
  const lines=[`<span class="hui-badge" data-tone="${tone}">${text}</span>`];
  if(source.lastFinishedAt||source.lastStartedAt){
    lines.push(`<small>${escapeHTML(rbacFormatTime(source.lastFinishedAt||source.lastStartedAt))}</small>`);
  }
  if(source.status==='success'){
    const c=source.lastCounts||{};
    const summary=lfT('{departments} 个部门 · {members} 人（{matched} 人已匹配，{unmatched} 人未匹配）','{departments} departments · {members} people ({matched} matched, {unmatched} unmatched)');
    lines.push(`<small>${escapeHTML(summary.replace('{departments}',c.departments||0).replace('{members}',c.members||0).replace('{matched}',c.matched||0).replace('{unmatched}',c.unmatched||0))}</small>`);
  }
  if(source.lastError)lines.push(`<small class="bot-record-error">${escapeHTML(source.lastError)}</small>`);
  return `<span class="rbac-sync-status" data-rbac-status>${lines.join('')}</span>`;
}

// 来源页顶部的四张指标卡：已匹配 / 未匹配 / 部门 / 角色。
function rbacMetricsHTML(state){
  const counts=(state&&state.counts)||{};
  const last=((state&&state.source)||{}).lastCounts||{};
  const tile=(tone,icon,value,label)=>`<div class="rbac-metric"><span class="rbac-metric-icon is-${tone}">${icon}</span><span class="rbac-metric-num"><b>${Number(value)||0}</b><small>${label}</small></span></div>`;
  return `<div class="rbac-metrics">`
    +tile('success',RBAC_ICONS.userCheck,last.matched,lfT('已匹配成员','Matched members'))
    +tile('warn',RBAC_ICONS.userWarn,last.unmatched,lfT('未匹配成员','Unmatched members'))
    +tile('info',RBAC_ICONS.building,counts.activeDepartments,lfT('启用部门','Active departments'))
    +tile('accent',RBAC_ICONS.shield,counts.roles,lfT('角色','Roles'))
    +`</div>`;
}

// 同步来源表单，参数是 state 接口返回的 source。AppSecret 永远不回填；
// AppKey 只知道末四位，所以输入框也留空。
function rbacSourceHTML(source){
  source=source||{};
  const interval=RBAC_INTERVALS.some(i=>i.minutes===source.intervalMinutes)?source.intervalMinutes:60;
  const matchBy=RBAC_MATCH_MODES.some(m=>m.id===source.matchBy)?source.matchBy:'login_name';
  const saved=source.configured
    ?lfT(`已保存 AppKey（末 4 位 ${escapeHTML(source.appKeyHint||'')}）和 AppSecret。留空保存则保持不变；换了 AppKey 就要重新填写 AppSecret。`,`AppKey (ending in ${escapeHTML(source.appKeyHint||'')}) and AppSecret are saved. Leave them empty to keep them; a new AppKey needs its AppSecret again.`)
    :lfT('还没有配置。填入钉钉企业内部应用的凭据后即可同步。','Not configured yet. Enter the credentials of the DingTalk enterprise app to sync.');
  const secretPlaceholder=lfT(
    source.appSecretConfigured?'已保存，留空则不修改':'应用的 AppSecret',
    source.appSecretConfigured?'Saved; leave empty to keep it':'The app secret',
  );
  return `
    <section class="platform-admin-main-card" id="rbacSourceCard">
      <div class="platform-admin-head">
        <div class="platform-admin-head-meta">
          <h2>${lfT('从钉钉同步组织架构','Sync the organization from DingTalk')}</h2>
          <p>${lfT('同步只读取部门和每位成员的 userid、姓名，不读取手机号和邮箱。应用需要在钉钉开发者后台开通通讯录读权限，并且通讯录可见范围要覆盖要同步的部门。','The sync reads departments and each person’s userid and name only, never phone numbers or email addresses. The app needs the contact read permissions in the DingTalk developer console, and its contact scope must cover the departments to sync.')}</p>
        </div>
        ${rbacSyncStatusHTML(source)}
      </div>
      <p class="rbac-muted" data-rbac-source-saved>${saved}</p>
      <form class="platform-shared-key-form" data-rbac-source-form autocomplete="off">
        <div class="rbac-form-grid">
          <label class="platform-field"><span>AppKey</span><input name="appKey" spellcheck="false" autocapitalize="off" maxlength="128" placeholder="dingxxxxxxxx"></label>
          <label class="platform-field"><span>AppSecret</span><input name="appSecret" type="password" autocomplete="new-password" spellcheck="false" maxlength="256" placeholder="${escapeHTML(secretPlaceholder)}"></label>
          <label class="platform-field"><span>${lfT('根部门 ID','Root department id')}</span><input name="rootDepartmentId" inputmode="numeric" maxlength="64" value="${escapeHTML(source.rootDepartmentId||'1')}"><small class="platform-field-hint">${lfT('默认 1，即整个企业。填某个部门的 ID 就只同步它的下级。','1 is the whole company. Enter a department id to sync only that subtree.')}</small></label>
          <label class="platform-field"><span>${lfT('账号匹配方式','Match accounts')}</span><select name="matchBy">${RBAC_MATCH_MODES.map(mode=>`<option value="${mode.id}"${mode.id===matchBy?' selected':''}>${lfT(mode.zh,mode.en)}</option>`).join('')}</select></label>
          <label class="platform-field"><span>${lfT('自动同步','Automatic sync')}</span><select name="intervalMinutes">${RBAC_INTERVALS.map(item=>`<option value="${item.minutes}"${item.minutes===interval?' selected':''}>${lfT(item.zh,item.en)}</option>`).join('')}</select></label>
        </div>
        <div class="platform-shared-key-actions">
          <button type="submit" class="button primary">${lfT('保存','Save')}</button>
          <button type="button" class="button ghost" data-rbac-sync>${lfT('立即同步','Sync now')}</button>
        </div>
      </form>
    </section>`;
}

function rbacOrgHTML(org){
  const departments=rbacFlattenDepartments((org&&org.departments)||[]);
  const memberTotal=departments.reduce((sum,d)=>sum+(Number(d.memberCount)||0),0);
  const rows=departments.map(d=>{
    const inactive=d.active===false;
    return `<div class="rbac-tree-row${inactive?' is-inactive':''}" role="listitem" style="padding-left:${8+d.depth*18}px">`+
      `<span class="rbac-tree-glyph">${RBAC_ICONS.folder}</span>`+
      `<span class="rbac-tree-name">${escapeHTML(d.name)}</span>`+
      (inactive?`<span class="hui-badge" data-size="sm" data-tone="muted">${lfT('已停用','Inactive')}</span>`:'')+
      `<span class="rbac-tree-count">${Number(d.memberCount)||0} ${lfT('人','members')}</span></div>`;
  }).join('');
  return `
    <section class="platform-admin-main-card" id="rbacOrgCard">
      <div class="platform-admin-head">
        <div class="platform-admin-head-meta">
          <h2>${lfT('组织架构','Organization')}</h2>
          <p>${lfT('组织架构由钉钉同步，只读：部门和人员的增减请在钉钉里操作，下一次同步后生效。标为「已停用」的部门在这次同步里没有再出现，不再参与权限计算。','The organization is synced from DingTalk and is read-only: change departments and people in DingTalk and they follow at the next sync. Departments marked inactive were missing from the last sync and no longer take part in permissions.')}</p>
        </div>
        <span class="platform-admin-count-pill">${lfT('已匹配','Matched')} ${memberTotal} ${lfT('人','members')} · ${departments.length} ${lfT('个部门','departments')}</span>
      </div>
      <div class="rbac-tree" role="list">${rows||`<p class="rbac-muted">${lfT('还没有同步过组织架构，请先在「同步设置」里完成一次同步。','No organization has been synced yet. Finish a sync under “Sync” first.')}</p>`}</div>
      <div class="rbac-unmatched" data-rbac-unmatched>${rbacUnmatchedHTML(rbacUI.unmatched)}</div>
    </section>`;
}

// 还没对应到平台账号的成员。可以搜索；每行一个按钮，由管理员指定账号。
function rbacUnmatchedHTML(unmatched){
  const items=(unmatched&&unmatched.items)||[];
  const total=Number((unmatched&&unmatched.total)||0);
  const head=`<div class="rbac-unmatched-head"><h3>${lfT('未匹配到账号的成员','Members without an account')}</h3>
    <div class="platform-search-wrap">${RBAC_ICON_SEARCH}<input data-rbac-unmatched-search placeholder="${lfT('搜索姓名或 userid','Search by name or userid')}" value="${escapeHTML(rbacUI.unmatchedQuery||'')}" autocomplete="off"></div></div>`;
  if(!items.length){
    return head+`<p class="rbac-muted">${rbacUI.unmatchedQuery?lfT('没有符合搜索条件的成员。','No member matches the search.'):lfT('同步到的成员都已对应到平台账号。','Every synced member maps to a platform account.')}</p>`;
  }
  return head+`<ul class="rbac-unmatched-list">${items.map(item=>{
    const name=item.name||item.externalUserId;
    const initial=(name.trim().charAt(0)||'?').toUpperCase();
    return `<li class="rbac-unmatched-row">
      <span class="rbac-avatar">${escapeHTML(initial)}</span>
      <span class="rbac-who"><span class="rbac-unmatched-name">${escapeHTML(name)}</span><code>${escapeHTML(item.externalUserId)}</code></span>
      <span class="rbac-unmatched-path">${(item.departments||[]).map(d=>escapeHTML(d.path||d.name)).join('、')}</span>
      <button type="button" class="button ghost small" data-rbac-bind="${escapeHTML(item.externalUserId)}">${lfT('绑定账号','Bind account')}</button>
    </li>`;
  }).join('')}</ul>`+
    (total>items.length?`<p class="rbac-muted">${lfT('这里只显示前','Showing the first')} ${items.length} ${lfT('人，共','of')} ${total} ${lfT('人，请用搜索缩小范围。','; narrow it down with the search.')}</p>`:'');
}

function rbacRoleCardHTML(role){
  const toneOf={'platform.admin':'error','project.write':'info','project.read':'success'};
  const permissions=(role.permissions||[]).map(id=>{
    const entry=RBAC_PERMISSIONS.find(p=>p.id===id);
    return `<span class="hui-badge" data-tone="${toneOf[id]||'muted'}">${RBAC_PERMISSION_ICONS[id]||''} ${lfT(entry?entry.zh:id,entry?entry.en:id)}</span>`;
  });
  const users=(role.users||[]).map(u=>`<span class="rbac-chip">${escapeHTML(u.chineseName?`${u.loginName}(${u.chineseName})`:u.loginName)}</span>`);
  const departments=(role.departments||[]).map(d=>`<span class="rbac-chip">${escapeHTML(d.path||d.name)}${d.active===false?` · ${lfT('已停用','inactive')}`:''}</span>`);
  return `<article class="rbac-card" data-rbac-role="${escapeHTML(role.id)}">
    <div class="rbac-card-head">
      <b>${escapeHTML(role.name)}</b>
      ${(role.permissions||[]).includes('platform.admin')?`<span class="hui-badge" data-size="sm" data-tone="error">${lfT('等同平台管理员','Same as platform administrator')}</span>`:''}
      <span class="rbac-card-actions">
        <button type="button" class="button ghost small" data-rbac-edit="${escapeHTML(role.id)}">${lfT('编辑','Edit')}</button>
        <button type="button" class="button ghost danger small" data-rbac-delete="${escapeHTML(role.id)}">${lfT('删除','Delete')}</button>
      </span>
    </div>
    ${role.description?`<p>${escapeHTML(role.description)}</p>`:''}
    <dl class="rbac-facts">
      <dt>${lfT('权限','Permissions')}</dt><dd>${permissions.join('')||'—'}</dd>
      <dt>${lfT('数据范围','Data scope')}</dt><dd>${rbacScopeLabel(role.dataScope)}</dd>
      <dt>${lfT('分配给部门','Departments')}</dt><dd>${departments.join('')||'—'}</dd>
      <dt>${lfT('指定成员','Members')}</dt><dd>${users.join('')||'—'}</dd>
    </dl>
  </article>`;
}

function rbacRoleListHTML(roles){
  return `<section class="platform-admin-main-card" id="rbacRolesCard">
    <div class="platform-admin-head">
      <div class="platform-admin-head-meta">
        <h2>${lfT('角色','Roles')}</h2>
        <p>${lfT('角色把权限分配给部门或成员，分配给部门时包含它的所有下级部门。「项目可写」只管需求、运行等内容；项目设置和成员仍只属于项目 Owner 和平台管理员。','A role grants permissions to departments or members; a department always brings its sub-departments. “Project write” covers content such as requirements and runs. Project settings and members stay with the project owner and the platform administrators.')}</p>
      </div>
      <button type="button" class="button primary" data-rbac-new>${lfT('新建角色','New role')}</button>
    </div>
    <div class="rbac-card-list">${(roles||[]).map(rbacRoleCardHTML).join('')||`<div class="rbac-empty">${RBAC_ICONS.shield}<b>${lfT('还没有角色','No roles yet')}</b><span>${lfT('建第一个角色之前，没有人获得任何新访问。点击右上角「新建角色」开始。','Nobody gains any new access before the first role exists. Start with “New role” in the corner.')}</span></div>`}</div>
  </section>`;
}

// 新建或编辑角色的表单。draft.userLogins 是登录名列表，提交时由服务端换成账号。
function rbacRoleFormHTML(draft,departments){
  draft=draft||{};
  const granted=draft.permissions||[];
  const scope=RBAC_SCOPES.some(s=>s.id===draft.dataScope)?draft.dataScope:'dept';
  return `<section class="platform-admin-main-card" id="rbacRoleFormCard">
    <div class="platform-admin-head">
      <div class="platform-admin-head-meta">
        <h2>${draft.id?lfT('编辑角色','Edit role'):lfT('新建角色','New role')}</h2>
        <p>${lfT('勾选「项目可写」会同时获得「项目只读」。只想给某几个人时，填「指定成员」。','“Project write” includes “Project read”. To give the role to a few people only, name them under “Members”.')}</p>
      </div>
    </div>
    <form class="platform-shared-key-form" data-rbac-role-form autocomplete="off">
      <div class="rbac-form-grid">
        <label class="platform-field"><span>${lfT('角色名称','Role name')}</span><input name="roleName" maxlength="64" required value="${escapeHTML(draft.name||'')}"></label>
        <label class="platform-field"><span>${lfT('说明（可选）','Description (optional)')}</span><input name="roleDescription" maxlength="255" value="${escapeHTML(draft.description||'')}"></label>
      </div>
      <fieldset class="rbac-fieldset"><legend>${lfT('权限','Permissions')}</legend>
        <div class="rbac-perm-grid">${RBAC_PERMISSIONS.map(p=>{
          const hint={ 'platform.admin':lfT('等同现有平台管理员，含全部项目与平台设置','Same as the existing platform administrator: every project and platform setting'),
            'project.write':lfT('建需求、发起运行、修改内容（含项目只读）','Create requirements, start runs, edit content (includes project read)'),
            'project.read':lfT('查看项目、需求与运行记录','View the project, its requirements and runs') }[p.id];
          return `<label class="rbac-perm-tile"><input type="checkbox" name="rolePermissions" value="${p.id}"${granted.includes(p.id)?' checked':''}><span class="rbac-perm-icon">${RBAC_PERMISSION_ICONS[p.id]||''}</span><span class="rbac-perm-text"><b>${lfT(p.zh,p.en)}</b><small>${hint}</small></span></label>`;
        }).join('')}</div>
      </fieldset>
      <fieldset class="rbac-fieldset"><legend>${lfT('能看到哪些项目','Which projects can be seen')}</legend>
        <div class="rbac-scope-row">${RBAC_SCOPES.map(s=>`<label class="rbac-scope-option"><input type="radio" name="roleScope" value="${s.id}"${s.id===scope?' checked':''}><span class="rbac-perm-text"><b>${rbacScopeLabel(s.id)}</b><small>${{all:lfT('不限制部门，所有挂载了部门的项目都可见','No department limit: every department-bound project is visible'),dept:lfT('项目挂在我所在部门或其上级部门时可见','Visible when the project sits in one of my departments or their parents'),dept_and_children:lfT('上面那些，再加挂在我下级部门的项目','The above, plus projects in my sub-departments')}[s.id]}</small></span></label>`).join('')}</div>
      </fieldset>
      <fieldset class="rbac-fieldset"><legend>${lfT('分配给部门（含下级部门）','Departments (sub-departments included)')}</legend>
        <div class="rbac-tree rbac-tree-picker">${rbacDepartmentTreeHTML(departments,draft.departmentIds||[],'roleDepartments')||`<span class="rbac-muted">${lfT('还没有同步过组织架构。','No organization has been synced yet.')}</span>`}</div>
      </fieldset>
      <label class="platform-field"><span>${lfT('指定成员（登录名，多个用逗号分隔）','Members (login names, comma separated)')}</span><input name="roleUsers" spellcheck="false" autocapitalize="off" value="${escapeHTML((draft.userLogins||[]).join(', '))}" placeholder="alice, bob"></label>
      <div class="platform-shared-key-actions">
        <button type="button" class="button ghost" data-rbac-role-cancel>${lfT('取消','Cancel')}</button>
        <button type="submit" class="button primary" data-rbac-role-save>${draft.id?lfT('保存','Save'):lfT('创建角色','Create role')}</button>
      </div>
    </form>
  </section>`;
}

function rbacProjectRowHTML(project){
  const chips=(project.departments||[]).map(d=>`<span class="rbac-chip" title="${escapeHTML(d.path||d.name)}">${escapeHTML(d.name)}${d.active===false?` · ${lfT('已停用','inactive')}`:''}</span>`);
  const color=/^#[0-9a-fA-F]{6}$/.test(project.color||'')?project.color:'';
  const initial=((project.name||project.id||'?').trim().charAt(0)||'?').toUpperCase();
  return `<div class="rbac-project-row" data-rbac-project="${escapeHTML(project.id)}">
    <span class="rbac-project-avatar"${color?` style="background:${escapeHTML(color)}26;border-color:${escapeHTML(color)}59;color:${escapeHTML(color)}"`:''}>${escapeHTML(initial)}</span>
    <span class="rbac-project-name"><b>${escapeHTML(project.name)}</b>${project.key?`<code>${escapeHTML(project.key)}</code>`:''}</span>
    <span class="rbac-project-visibility"><span class="hui-badge" data-size="sm" data-tone="${project.open?'accent':'muted'}">${project.open?lfT('全员可见','Visible to everyone'):`${Number(project.memberCount)||0} ${lfT('位成员','members')}`}</span></span>
    <span class="rbac-project-departments">${chips.join('')||`<span class="rbac-muted">${lfT('尚未挂载部门','No department yet')}</span>`}</span>
    <button type="button" class="button ghost small" data-rbac-project-edit="${escapeHTML(project.id)}">${lfT('设置部门','Set departments')}</button>
  </div>`;
}

// 每个项目一行：谁能看到，挂在哪些部门。
function rbacProjectScopeHTML(projects){
  return `<section class="platform-admin-main-card" id="rbacProjectsCard">
    <div class="platform-admin-head">
      <div class="platform-admin-head-meta">
        <h2>${lfT('项目范围','Projects')}</h2>
        <p>${lfT('把项目挂在部门上。挂在哪个部门，该部门及其下级部门里持有对应权限的成员就能看到它。挂在越靠上的部门可见范围越大，挂在根部门就是全公司共享；不挂部门时只有项目成员和平台管理员可见。','Attach projects to departments. Members holding a matching permission in that department and below can then see the project. The higher the department, the wider the audience: the root department means the whole company. A project without a department stays with its members and the platform administrators.')}</p>
      </div>
    </div>
    <div class="rbac-project-list">${(projects||[]).map(rbacProjectRowHTML).join('')||`<p class="rbac-muted">${lfT('还没有项目。','There are no projects yet.')}</p>`}</div>
  </section>`;
}

function rbacProjectDepartmentEditorHTML(project,departments){
  const selected=((project&&project.departments)||[]).map(d=>d.id);
  return `<section class="platform-admin-main-card" id="rbacProjectEditorCard">
    <div class="platform-admin-head">
      <div class="platform-admin-head-meta">
        <h2>${lfT('设置项目挂在哪些部门','Set the departments of the project')}</h2>
        <p><b>${escapeHTML(project.name)}</b>${lfT('：该部门及其下级部门里持有对应权限的成员就能看到它。一个部门都不勾，就只有项目成员和平台管理员可见。',': members holding a matching permission in those departments and below can see it. With none selected, only project members and platform administrators can.')}</p>
      </div>
    </div>
    <form class="platform-shared-key-form" data-rbac-project-form autocomplete="off">
      <div class="rbac-tree rbac-tree-picker">${rbacDepartmentTreeHTML(departments,selected,'projectDepartments')}</div>
      <div class="platform-shared-key-actions">
        <button type="button" class="button ghost" data-rbac-project-cancel>${lfT('取消','Cancel')}</button>
        <button type="submit" class="button primary" data-rbac-project-save="${escapeHTML(project.id)}">${lfT('保存','Save')}</button>
      </div>
    </form>
  </section>`;
}

// ---- 提交给接口的数据 ----

// 表单字段 → PUT /api/rbac/source 的请求体。留空的 AppKey、AppSecret 不发送，
// 服务端据此保留已保存的值。
function rbacSourcePayload(fields){
  fields=fields||{};
  const payload={
    rootDepartmentId:String(fields.rootDepartmentId||'').trim(),
    matchBy:fields.matchBy||'login_name',
    intervalMinutes:Number(fields.intervalMinutes)||0,
  };
  if(String(fields.appKey||'').trim())payload.appKey=String(fields.appKey).trim();
  if(String(fields.appSecret||'').trim())payload.appSecret=String(fields.appSecret).trim();
  return payload;
}

// 勾选且可用的选项的值。已停用的部门显示为勾选但禁用，所以不会出现在结果里。
function rbacCheckedValues(inputs){
  const out=[];
  const seen=new Set();
  Array.from(inputs||[]).forEach(input=>{
    if(input&&input.checked&&!input.disabled&&!seen.has(input.value)){
      seen.add(input.value);
      out.push(input.value);
    }
  });
  return out;
}

// 登录名列表：逗号、中文逗号、分号和空白都算分隔符。
function rbacParseLogins(text){
  const out=[];
  const seen=new Set();
  String(text||'').split(/[\s,，;；]+/).forEach(login=>{
    login=login.trim();
    if(login&&!seen.has(login)){
      seen.add(login);
      out.push(login);
    }
  });
  return out;
}

const RBAC_IMPLIES={'platform.admin':['project.read','project.write'],'project.write':['project.read']};
// 勾选某项权限时自动一起勾上的权限。
function rbacImpliedPermissions(id){
  return RBAC_IMPLIES[id]||[];
}

// 提交的权限按用户勾选的顺序排列（rbacCheckedValues 已是 DOM 顺序，即用户意图顺序）。
function rbacOrderedPermissions(permissions){
  return permissions;
}

// 表单取到的值 → POST/PUT /api/rbac/roles 的请求体。
function rbacRolePayload(input){
  input=input||{};
  return {
    name:String(input.name||'').trim(),
    description:String(input.description||'').trim(),
    permissions:Array.from(input.permissions||[]),
    dataScope:input.scope||'dept',
    departmentIds:Array.from(input.departmentIds||[]),
    userLogins:rbacParseLogins(input.users),
  };
}

// ---- 加载与交互 ----

function rbacStopPolling(){
  if(rbacUI.timer){
    clearTimeout(rbacUI.timer);
    rbacUI.timer=null;
  }
}

// 平台管理切到「组织与权限」时调用。开关没打开或平台没开登录时，只显示一段说明。
async function loadPlatformRbac(host){
  const shell=host.querySelector('#rbacShell');
  if(!shell)return;
  rbacStopPolling();
  Object.assign(rbacUI,{state:null,org:null,roles:null,projects:null,unmatched:null,unmatchedQuery:'',editingRole:null,editingProject:null});
  if(!RBAC_SECTIONS.some(section=>section.id===rbacUI.section))rbacUI.section='source';
  try{
    rbacUI.state=await api(`${RBAC_ENDPOINT}/state`,{silent:true});
  }catch(error){
    shell.innerHTML=`<section class="platform-admin-main-card"><p class="bot-record-error">${escapeHTML(error.message)}</p></section>`;
    return;
  }
  const notice=rbacNoticeHTML(rbacUI.state);
  if(notice){
    shell.innerHTML=notice;
    return;
  }
  await rbacRenderSection(shell);
}

// 渲染当前小节。ticket 用来丢弃过期的响应：用户已经切到别的小节时，晚到的数据不再写入。
async function rbacRenderSection(shell){
  const body=shell.querySelector('#rbacSectionBody');
  const bar=shell.querySelector('.rbac-sections');
  if(!body)return;
  const ticket=rbacUI.ticket=(rbacUI.ticket||0)+1;
  const stale=()=>ticket!==rbacUI.ticket;
  if(bar)bar.outerHTML=rbacSectionsHTML(rbacUI.section);
  shell.querySelectorAll('[data-rbac-section]').forEach(button=>{
    button.onclick=()=>{
      rbacUI.section=button.dataset.rbacSection;
      rbacUI.editingRole=null;
      rbacUI.editingProject=null;
      rbacRenderSection(shell);
    };
  });
  try{
    switch(rbacUI.section){
      case 'org':await rbacRenderOrg(body,stale);break;
      case 'roles':await rbacRenderRoles(body,stale);break;
      case 'projects':await rbacRenderProjects(body,stale);break;
      default:rbacRenderSource(body);
    }
  }catch(error){
    if(!stale())body.innerHTML=`<p class="bot-record-error">${escapeHTML(error.message)}</p>`;
  }
}

function rbacRenderSource(body){
  body.innerHTML=rbacMetricsHTML(rbacUI.state)+rbacSourceHTML(rbacUI.state.source||{});
  const form=body.querySelector('[data-rbac-source-form]');
  const submit=form.querySelector('button[type="submit"]');
  form.onsubmit=async event=>{
    event.preventDefault();
    submit.disabled=true;
    try{
      rbacUI.state=await api(`${RBAC_ENDPOINT}/source`,{method:'PUT',body:JSON.stringify(rbacSourcePayload(Object.fromEntries(new FormData(form))))});
      toast(lfT('同步设置已保存','Sync settings saved'),'ok');
      rbacUI.org=null;
      rbacRenderSource(body);
    }catch(error){
      toast(error.message,'err');
      submit.disabled=false;
    }
  };
  const sync=body.querySelector('[data-rbac-sync]');
  sync.onclick=()=>rbacSyncNow(body,sync);
}

// 立即同步：接口在拿到租约后才返回，之后每两秒读一次状态，直到不再处于同步中。
async function rbacSyncNow(body,button){
  button.disabled=true;
  try{
    await api(`${RBAC_ENDPOINT}/sync`,{method:'POST'});
  }catch(error){
    toast(error.message,'err');
    rbacRenderSource(body);
    return;
  }
  toast(lfT('已开始同步','Sync started'),'ok');
  const startedAt=Date.now();
  rbacUI.state=await rbacReadState();
  const tick=async()=>{
    if(!body.isConnected){
      rbacStopPolling();
      return;
    }
    rbacUI.state=await rbacReadState();
    body.querySelectorAll('.rbac-sync-status').forEach(element=>{
      if(!element.parentElement.closest('.rbac-sync-status'))element.outerHTML=rbacSyncStatusHTML(rbacUI.state.source);
    });
    const status=rbacUI.state.source?(rbacUI.state.source.status||''):'';
    if(status!=='running'||Date.now()-startedAt>5*60*1000){
      rbacUI.timer=null;
      rbacUI.org=null;
      rbacRenderSource(body);
      if(status==='success')toast(lfT('同步完成','Sync finished'),'ok');
      else if(status==='failed')toast(lfT('同步失败，请查看同步状态里的错误信息','The sync failed; see the error in the sync status'),'err');
      return;
    }
    rbacUI.timer=setTimeout(tick,2000);
  };
  await tick();
}

async function rbacReadState(){
  try{
    return await api(`${RBAC_ENDPOINT}/state`,{silent:true});
  }catch(error){
    return rbacUI.state||{};
  }
}

// 组织架构和未匹配成员。未匹配成员按搜索词读取，保留在 rbacUI 里供重绘。
async function rbacRenderOrg(body,stale){
  body.innerHTML=`<p class="rbac-muted">${lfT('加载中','Loading')}</p>`;
  const [org,unmatched]=await Promise.all([
    api(`${RBAC_ENDPOINT}/org`,{silent:true}),
    api(`${RBAC_ENDPOINT}/org/unmatched?limit=50&query=${encodeURIComponent(rbacUI.unmatchedQuery)}`,{silent:true}),
  ]);
  if(stale())return;
  rbacUI.unmatched=unmatched;
  rbacUI.org=org;
  body.innerHTML=rbacOrgHTML(org);
  rbacBindUnmatched(body);
}

// 渲染未匹配成员区并接上交互。重绘会换掉搜索框，所以搜索框的接线也在这里做。
function rbacBindUnmatched(body){
  const holder=body.querySelector('[data-rbac-unmatched]');
  if(!holder)return;
  holder.innerHTML=rbacUnmatchedHTML(rbacUI.unmatched);
  const search=holder.querySelector('[data-rbac-unmatched-search]');
  let timer=null;
  search.oninput=()=>{
    clearTimeout(timer);
    timer=setTimeout(async()=>{
      rbacUI.unmatchedQuery=search.value.trim();
      try{
        rbacUI.unmatched=await api(`${RBAC_ENDPOINT}/org/unmatched?limit=50&query=${encodeURIComponent(rbacUI.unmatchedQuery)}`,{silent:true});
      }catch(error){
        toast(error.message,'err');
        return;
      }
      rbacBindUnmatched(body);
    },300);
  };
  holder.querySelectorAll('[data-rbac-bind]').forEach(button=>{
    button.onclick=()=>rbacBindMember(body,button.dataset.rbacBind);
  });
}

async function rbacBindMember(body,externalUserId){
  const login=await afPrompt({
    title:lfT('绑定平台账号','Bind a platform account'),
    message:lfT(`外部人员 ${externalUserId} 对应哪个平台账号？填登录名。`,`Which platform account is ${externalUserId}? Enter its login name.`),
    messageData:true,
    label:lfT('登录名','Login name'),
    placeholder:'alice',
    confirmText:lfT('绑定','Bind'),
  });
  const loginName=String(login||'').trim();
  if(!loginName)return;
  try{
    await api(`${RBAC_ENDPOINT}/org/identities`,{method:'POST',body:JSON.stringify({externalUserId,loginName})});
  }catch(error){
    toast(error.message,'err');
    return;
  }
  toast(lfT('已绑定','Account bound'),'ok');
  await rbacRenderOrg(body,()=>false);
}

// 角色表单里的部门勾选树要用到组织架构；没取过时取一次。
async function rbacDepartments(){
  if(!rbacUI.org)rbacUI.org=await api(`${RBAC_ENDPOINT}/org`,{silent:true});
  return (rbacUI.org&&rbacUI.org.departments)||[];
}

async function rbacRenderRoles(body,stale){
  body.innerHTML=`<p class="rbac-muted">${lfT('加载中','Loading')}</p>`;
  const [roles,departments]=await Promise.all([api(`${RBAC_ENDPOINT}/roles`,{silent:true}),rbacDepartments()]);
  if(stale())return;
  rbacUI.roles=roles;
  if(rbacUI.editingRole){
    rbacRenderRoleForm(body,departments);
    return;
  }
  body.innerHTML=rbacRoleListHTML(roles);
  const create=body.querySelector('[data-rbac-new]');
  if(create)create.onclick=()=>{rbacUI.editingRole={};rbacRenderRoleForm(body,departments);};
  body.querySelectorAll('[data-rbac-edit]').forEach(button=>{
    button.onclick=()=>{
      const role=roles.find(item=>item.id===button.dataset.rbacEdit);
      if(!role)return;
      rbacUI.editingRole={
        id:role.id,name:role.name,description:role.description,permissions:role.permissions||[],
        dataScope:role.dataScope,departmentIds:(role.departments||[]).map(d=>d.id),
        userLogins:(role.users||[]).map(user=>user.loginName),
      };
      rbacRenderRoleForm(body,departments);
    };
  });
  body.querySelectorAll('[data-rbac-delete]').forEach(button=>{
    button.onclick=async()=>{
      const role=roles.find(item=>item.id===button.dataset.rbacDelete);
      if(!role||!await afConfirm({
        title:lfT('删除角色','Delete role'),
        message:lfT(`确定删除角色「${role.name}」？通过它获得的项目访问和管理员身份会立即失效。`,`Delete the role “${role.name}”? The project access and any administrator status granted through it end at once.`),
        messageData:true,
        confirmText:lfT('删除','Delete'),
        danger:true,
      }))return;
      try{
        await api(`${RBAC_ENDPOINT}/roles/${encodeURIComponent(role.id)}`,{method:'DELETE'});
      }catch(error){
        toast(error.message,'err');
        return;
      }
      toast(lfT('角色已删除','Role deleted'),'ok');
      await rbacRenderRoles(body,stale);
    };
  });
}

function rbacRenderRoleForm(body,departments){
  const draft=rbacUI.editingRole;
  body.innerHTML=rbacRoleFormHTML(draft,departments);
  const form=body.querySelector('[data-rbac-role-form]');
  // 提交的权限按用户勾选的顺序排列，先勾的在前。
  const checkedOrder=[];
  const remember=id=>{
    if(!checkedOrder.includes(id))checkedOrder.push(id);
  };
  (draft.permissions||[]).forEach(remember);
  // 勾上「项目可写」或「平台管理」时，把它们包含的权限一起勾上。
  form.querySelectorAll('[name="rolePermissions"]').forEach(box=>{
    box.onchange=()=>{
      if(box.checked)remember(box.value);
      else{
        const at=checkedOrder.indexOf(box.value);
        if(at>=0)checkedOrder.splice(at,1);
      }
      ['project.write','platform.admin'].forEach(id=>{
        const source=form.querySelector(`[name="rolePermissions"][value="${id}"]`);
        if(!source||!source.checked)return;
        rbacImpliedPermissions(id).forEach(implied=>{
          const target=form.querySelector(`[name="rolePermissions"][value="${implied}"]`);
          if(target)target.checked=true;
          if(source.checked)remember(implied);
        });
      });
    };
  });
  form.onsubmit=async event=>{
    event.preventDefault();
    const payload=rbacRolePayload({
      name:form.elements.roleName.value,
      description:form.elements.roleDescription.value,
      permissions:checkedOrder,
      scope:(form.querySelector('[name="roleScope"]:checked')||{}).value,
      departmentIds:rbacCheckedValues(form.querySelectorAll('[name="roleDepartments"]')),
      users:form.elements.roleUsers.value,
    });
    if(!payload.permissions.length){
      toast(lfT('请至少选择一项权限','Choose at least one permission'),'err');
      return;
    }
    if(!payload.departmentIds.length&&!payload.userLogins.length){
      toast(lfT('请至少分配一个部门或一名成员','Assign at least one department or one member'),'err');
      return;
    }
    const save=form.querySelector('[data-rbac-role-save]');
    save.disabled=true;
    try{
      await api(`${RBAC_ENDPOINT}/roles${draft.id?`/${encodeURIComponent(draft.id)}`:''}`,{method:draft.id?'PUT':'POST',body:JSON.stringify(payload)});
    }catch(error){
      toast(error.message,'err');
      save.disabled=false;
      return;
    }
    toast(lfT('角色已保存','Role saved'),'ok');
    rbacUI.editingRole=null;
    rbacUI.org=null;
    await rbacRenderRoles(body,()=>false);
  };
  form.querySelector('[data-rbac-role-cancel]').onclick=async()=>{
    rbacUI.editingRole=null;
    await rbacRenderRoles(body,()=>false);
  };
}

async function rbacRenderProjects(body,stale){
  body.innerHTML=`<p class="rbac-muted">${lfT('加载中','Loading')}</p>`;
  const [projects,departments]=await Promise.all([api(`${RBAC_ENDPOINT}/projects`,{silent:true}),rbacDepartments()]);
  if(stale())return;
  if(rbacUI.editingProject){
    const project=projects.find(item=>item.id===rbacUI.editingProject);
    if(!project){
      rbacUI.editingProject=null;
      await rbacRenderProjects(body,stale);
      return;
    }
    body.innerHTML=rbacProjectDepartmentEditorHTML(project,departments);
    const form=body.querySelector('[data-rbac-project-form]');
    form.onsubmit=async event=>{
      event.preventDefault();
      const save=form.querySelector('[data-rbac-project-save]');
      save.disabled=true;
      try{
        await api(`${RBAC_ENDPOINT}/projects/${encodeURIComponent(project.id)}/departments`,{method:'PUT',body:JSON.stringify({departmentIds:rbacCheckedValues(form.querySelectorAll('[name="projectDepartments"]'))})});
      }catch(error){
        toast(error.message,'err');
        save.disabled=false;
        return;
      }
      toast(lfT('项目范围已保存','Project departments saved'),'ok');
      rbacUI.editingProject=null;
      await rbacRenderProjects(body,()=>false);
    };
    form.querySelector('[data-rbac-project-cancel]').onclick=async()=>{
      rbacUI.editingProject=null;
      await rbacRenderProjects(body,()=>false);
    };
    return;
  }
  body.innerHTML=rbacProjectScopeHTML(projects);
  body.querySelectorAll('[data-rbac-project-edit]').forEach(button=>{
    button.onclick=()=>{
      rbacUI.editingProject=button.dataset.rbacProjectEdit;
      rbacRenderProjects(body,()=>false);
    };
  });
}
