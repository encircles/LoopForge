# LoopForge 组织机构级 RBAC 设计方案

版本 1，日期 2026-12-17。状态：实施完成（自动化测试全部通过；钉钉真实环境联调待做）。分支 `feat/rbac`，基于 `main@be0cd5d1`。实施计划见 `docs/superpowers/plans/2026-12-17-org-rbac.md`。

## 1. 背景与目标

公司内部部署 LoopForge，员工和部门都在钉钉里。平台现在只有两层写死的权限：平台管理员（`users.platform_role` 或环境变量白名单），以及项目内的 Owner / 维护者 / 成员 / 只读成员。新人要看到本部门的项目，得有人逐个把他加进项目；项目一多，这件事既做不过来也管不准。

本方案新增一套独立的 RBAC 子系统：从钉钉同步组织和人员，把项目挂到部门上，用角色决定“谁能看到哪些项目、能做什么”。

**目标**

- 组织架构只读，来自钉钉企业内部应用，定时或手动全量同步。
- 部门决定可见的项目范围：项目挂在部门上，成员按所在部门获得访问。
- 平台功能按角色分配。第一版三项：平台管理、项目只读、项目可写。
- 独立于现有权限模型。开关 `AGENTFLOW_RBAC_ENABLED` 关闭时，平台行为与现在完全一致，请求路径不读写任何 RBAC 表。
- 现有权限规则保留，并与 RBAC 取并集：启用 RBAC 只会增加访问，不会让任何人失去已有的访问。

**非目标**

- 不改项目成员模型、入项审批、项目设置与删除权限。
- 不在平台里增删改组织架构，只做只读同步。
- 不做审批流，不替代登录认证，仍用平台现有的登录方式。
- 不读取通讯录里的手机号、邮箱等个人信息。

**反目标（出现即算失败）**

- 开关关闭后仍有行为差异，或请求路径访问了 RBAC 表。
- 一启用就锁死：没有任何角色的人失去原有访问。
- 公司真实通讯录数据、AppSecret 出现在仓库、日志或测试里。
- “项目可写”只能看页面：Runner 分配、项目凭据仍按显式成员判断，导致 RBAC 成员跑不了 LOOP。

## 2. 现状

以下事实已对照 `main@be0cd5d1` 的源码核对。 [项目权限入口](../../internal/httpapi/project_write_access.go) · [平台管理员](../../internal/repo/platform_admin.go) · [Runner 共享](../../internal/repo/runner_sharing.go)

| 位置 | 现在的行为 | 本次改动 |
| --- | --- | --- |
| `internal/httpapi/project_write_access.go` | 读走 `projectReadAllowed`、`visibleProjectIDSet`、`filterVisibleProjects`、`requireProjectReader`，写走 `projectMemberWrites`。没有 Owner 也没有成员的“开放项目”对所有人可见可写 | 五个函数各追加一条 RBAC 判断 |
| `UsersRepo.IsPlatformAdmin` | 环境变量白名单或 `users.platform_role=admin` | 追加“持有 `platform.admin` 权限的角色” |
| `RunnersRepo.writableRunnerProject`、`runnerSharedByWritableOwner` | 责任人、机器绑定人必须是项目的可写成员 | 追加 RBAC 项目可写 |
| `Engine.autoAssignCandidates` | 责任人不是可写成员时不给候选机器 | 追加 RBAC 项目可写 |
| `domain.ProjectCredentialAccess` 的调用点 | 成员、Owner、平台管理员可用项目凭据 | 运行和助手对话两处追加 RBAC 项目可写 |
| `workbenchProjectAllowsUser`、`scheduleProjectWriter` | 助手按项目成员判断 | 追加 RBAC 对应权限 |
| 平台扩展方式 | 没有插件运行时。`docs/architecture.md`、`docs/open-source-scope.md` 约定的扩展形态是“独立模块，部署相关适配器隔离” | RBAC 按这个形态实现 |

所有 HTTP 读写鉴权都收敛在上表第一行的五个函数里；MCP 工具、需求、运行、任务、资产、进化等入口都经过它们。

## 3. 约束

- **仓库约定。** 遵守根目录 `AGENTS.md`：一个领域一个 Repo（新增 `RbacRepo`，在 `newStore` 装配）；不在 `Store` 上加领域方法；跨领域只靠 `newStore` 里的显式指针注入，不允许循环依赖；代码不做迁移和 seed，`repo.Open()` 只补缺失的表和列；新增领域新建自己的 handler struct。
- **隐私。** `AGENTS.md` 要求不得把员工数据、凭据、内部基础设施信息带进仓库。测试和文档只用虚构数据。
- **数据源。** 生产只有 MySQL，测试是进程内 SQLite。两边都要能跑，不用跨表比较字符列的 JOIN（排序规则不一致会报 `Illegal mix of collations`）。
- **前端。** 沿用 `design.md`：Harness 设计令牌，不声明新的 `--hui-*`，状态标识用 `.hui-badge[data-tone]`，中英文案走 `lfT`。

[仓库约定](../../AGENTS.md) · [前端约定](../../design.md)

## 4. 方案比较

**A. 改造现有权限模型。** 把 `project_members` 扩成“用户-角色-数据范围”，重写现有鉴权。代价是动到所有现有规则和测试，社区分支难以保持同步，也不满足“独立于当前框架”。

**B. 网关层拦截。** 在反向代理或中间件里按路径判断。代价是路径和数据范围都拿不到项目与部门的真实关系，Runner 分配、引擎里的成员判断也拦不到。

**C. 独立 RBAC 子系统，在现有权限判断处单点接入（选定）。** 新增自己的表、Repo、handler 和管理页；现有权限判断点只各加一句“或者 RBAC 允许”。开关关闭时这些判断直接短路，行为不变。代价是现有代码有十几处各加一行，需要在设计里逐处列清楚。

选 C 的原因：这是唯一能同时做到“独立”“可整体关闭”“数据范围判断准确”的方案。接入点固定且少，评审时可以逐处核对。

## 5. 总体结构

```text
钉钉通讯录 ─(定时 / 手动全量拉取)→ rbac.Syncer → RbacRepo.ApplyOrgSnapshot → rbac_* 表
                                                                             │ 单事务写入，revision + 1
平台管理员 → /api/rbac/* (rbacHandlers) → 角色、项目与部门的绑定、同步配置 ───────┘
                                                                             ▼
                                                每个实例的内存快照，每 5 秒核对 revision
                                                                             │
现有权限判断点 → 旧规则成立？─是→ 放行
       │否
       └→ RBAC 快照：持有对应权限，且项目在数据范围内？─是→ 放行，否则 403
```

新增与修改的文件：

```text
internal/domain/rbac.go              类型、权限目录、校验、纯内存的权限计算
internal/repo/rbac_models.go         rbac_* 表的行结构
internal/repo/rbac.go                RbacRepo、开关、内存快照、权限查询
internal/repo/rbac_org.go            组织快照落库、身份匹配与手工绑定
internal/repo/rbac_roles.go          角色增删改查、项目与部门的绑定
internal/repo/rbac_sync.go           同步来源配置、同步租约与状态
internal/rbac/source.go              Source 接口（钉钉、企微、飞书都按它接入）
internal/rbac/source_dingtalk.go     钉钉通讯录适配器
internal/rbac/sync.go                Syncer：租约、拉取、落库、定时
internal/httpapi/rbac.go             rbacHandlers：开关状态、来源配置、立即同步
internal/httpapi/rbac_org.go         rbacHandlers：组织架构、未匹配成员、手工绑定
internal/httpapi/rbac_roles.go       rbacHandlers：角色、项目范围
web/app/platform-rbac.js             平台管理 → 组织与权限
web/app/rbac.css
migrations/057_rbac.sql              基线建表脚本（官方 Compose 安装执行）
```

依赖方向只有一个：`httpapi → rbac → repo → domain`。repo 内部是 `UsersRepo → RbacRepo`、`RunnersRepo → RbacRepo`，`RbacRepo` 不指向任何其他领域，需要用户信息时由调用方当参数传入。

## 6. 权限模型

**权限**（第一版固定三项，目录可扩展）

| 权限 | 含义 | 蕴含 |
| --- | --- | --- |
| `platform.admin` | 平台管理，等同现有的平台管理员 | 下面两项 |
| `project.write` | 项目可写：需求、运行、资产等内容写操作，含运行所需的机器分配和项目凭据使用 | `project.read` |
| `project.read` | 项目只读：查看项目及其内容 | 无 |

“项目可写”不包含项目设置、成员管理、删除与恢复、入项审批，这些仍只属于项目 Owner 和平台管理员。

**数据范围**（决定角色能打开哪些项目）

| 取值 | 名称 | 打开的项目 |
| --- | --- | --- |
| `all` | 全部项目 | 所有项目 |
| `dept` | 本人部门及上级部门 | 挂在本人所在部门或其任一上级部门的项目 |
| `dept_and_children` | 本人部门、上级部门及下级部门 | 上面那些，再加挂在本人所在部门下级部门的项目 |

`platform.admin` 角色的数据范围恒为 `all`。

**规则**

1. 项目挂在部门上，一个项目可以挂多个部门。
2. 成员所在部门来自组织同步，只算仍在组织里的部门。
3. 角色分配给部门时，包含该部门及其所有下级部门的成员；也可以直接分配给指定成员。
4. 一个成员的角色 = 直接分配给他的，加上通过所在部门（含下级部门）分配的。
5. 挂在越靠近根的部门，可见范围越大：挂在根部门就是全公司共享，挂在中心就是中心内共享，挂在小组就只有这个小组。

**例子**

组织：`公司` → `研发中心` → `平台组`、`测试组`；`公司` → `财务部`。

| 项目 | 挂在 | 谁能看 |
| --- | --- | --- |
| 全员大会 | 公司 | 持有只读或可写角色的所有人 |
| 研发共享 | 研发中心 | 研发中心及其下级部门的成员 |
| 核心服务 | 平台组 | 平台组成员；持有“及下级”范围角色的研发中心负责人 |
| 报销系统 | 财务部 | 财务部成员；持有“及下级”范围角色的公司负责人 |

两个角色就能覆盖全公司：“员工”（只读，`dept`，分配给公司）和“负责人”（可写，`dept_and_children`，分配给对应部门或指定成员）。

## 7. 生效规则：与现有权限合并

| 场景 | 结果 |
| --- | --- |
| 平台管理员（白名单、`platform_role`，或持有 `platform.admin` 的角色） | 全部访问，走现有管理员路径 |
| 项目 Owner 或成员 | 保持原有访问 |
| 开放项目（没有 Owner 也没有成员） | 保持对所有人开放 |
| 其他人 | 旧规则和 RBAC 任一成立即放行 |
| 没有持有任何角色的人 | 与启用前完全一样 |
| RBAC 快照加载失败且本机没有缓存 | RBAC 不授予任何访问，退回旧规则 |
| 开关关闭 | 不读取 RBAC，行为与现在一致 |

## 8. 数据模型

七个表，全部带 `rbac_` 前缀。由 gorm 增量建表，`migrations/057_rbac.sql` 提供等价的基线脚本。

| 表 | 内容 |
| --- | --- |
| `rbac_departments` | 部门。`id` 形如 `dingtalk:123`，带父部门、名称、展示路径、深度、排序、是否仍在组织中 |
| `rbac_department_members` | 部门与外部人员的对应关系。`user_id` 为 0 表示还没匹配到平台账号 |
| `rbac_external_identities` | 管理员手工建立的“外部人员 → 平台账号”绑定 |
| `rbac_roles` | 角色。权限、分配的部门、分配的成员以 JSON 列保存，名称唯一 |
| `rbac_project_departments` | 项目与部门的绑定 |
| `rbac_sync_sources` | 同步来源。第一版只有一行：应用 Key、加密后的 Secret、根部门、匹配方式、同步间隔、同步租约和上次同步结果 |
| `rbac_meta` | 单行，`revision` 计数器。RBAC 表有任何写入时在同一事务里加一 |

约定：

- 组织同步时消失的部门标记为停用，不删除，这样角色和项目上的绑定不会丢；重新出现时自动恢复。停用的部门不参与任何权限计算。
- 所有时间列都是 UTC。
- 建表时给含姓名的四张表（部门、成员、角色、身份绑定）指定 utf8mb4，生僻字和表情不会写坏。

## 9. 身份匹配

同步得到的是钉钉的 `userid` 和姓名，要对应到平台账号才有意义。

匹配顺序，先命中的生效：

1. **手工绑定。** 管理员在“未匹配成员”里为外部人员指定平台账号。手工绑定优先于自动匹配。
2. **自动匹配。** 按同步配置里的方式二选一：`login_name`（默认，钉钉 userid 与平台登录名比较，忽略大小写）或 `staff_id`（钉钉 userid 与平台账号的工号比较）。
3. 都没有命中时记为未匹配，成员列表里能看到，管理员可以补手工绑定。

新账号的两种情况都不用等下一次同步：

- 每次同步落库时会对全部成员重新匹配一遍。
- 平台写入账号（注册、登录刷新资料）时，`UsersRepo` 通过注入的指针通知 `RbacRepo`，把外部标识与之相同的未匹配行补上。

## 10. 组织同步

**来源接口。** `internal/rbac/source.go` 定义 `Source`：`Fetch(ctx) (RBACOrgSnapshot, error)`。钉钉是第一个实现；企微、飞书以后各自实现同一个接口即可，不改同步和权限逻辑。

**钉钉适配器**（`source_dingtalk.go`）拉取一次完整快照：

| 步骤 | 接口 | 说明 |
| --- | --- | --- |
| 取令牌 | `POST https://api.dingtalk.com/v1.0/oauth2/accessToken` | 缓存到过期前，失效时刷新一次并重试 |
| 根部门 | `POST https://oapi.dingtalk.com/topapi/v2/department/get` | 默认根部门 ID 为 1，可配置为某个子树 |
| 下级部门 | `POST https://oapi.dingtalk.com/topapi/v2/department/listsub` | 只返回下一级，从根开始逐层遍历 |
| 部门成员 | `POST https://oapi.dingtalk.com/topapi/user/listsimple` | 只返回 `userid` 和 `name`，游标分页，每页 100 |

选 `user/listsimple` 而不是 `user/list`：前者只需要“通讯录部门成员读权限”，不返回手机号、邮箱等字段，符合“不读取个人信息”的目标。

保护措施：

- 规模上限：5000 个部门、20 万成员、深度 64，超限即失败，不落库。
- 瞬时错误重试：系统繁忙、触发限流、HTTP 429 和 5xx，最多 3 次；其他错误码直接失败，错误信息带原始 `errcode`。
- 权限不足时给出明确提示：需要在钉钉开发者后台开通通讯录部门信息和部门成员的读权限，并且应用的通讯录可见范围要覆盖要同步的部门。
- 遍历中遇到已被删除的部门（`60003`）跳过，不算失败。
- 限速：默认每 40 毫秒最多一个请求，4 个并发拉取成员。
- 请求地址可用环境变量覆盖，方便走企业代理。

**同步过程**（`internal/rbac/sync.go`）：

1. 取租约：在 `rbac_sync_sources` 上按 `lease_until` 抢占，有效期 15 分钟。多副本部署时同一时间只有一个副本在同步；进程崩溃后租约到期自动释放。
2. 拉取快照。
3. **单事务落库**：新增或变更的部门写入，消失的部门停用，成员按部门整体比对、只重写有变化的部门。全部成功后 `revision + 1`。任何一步失败，已有的组织数据原样保留。
4. 记录结果：成功记时间和统计，失败记错误信息。
5. **空结果保护**：新快照没有任何成员，而库里已有成员时，拒绝落库并报告失败，避免权限配置错误把组织清空。

调度：每分钟检查一次。手动同步随时可以触发；定时同步按配置的间隔（仅手动、30 分钟、1 小时、6 小时、每天），上次失败后 5 分钟再试。

## 11. 缓存与一致性

- 每个实例在内存里保存一份权限快照（角色、部门、已匹配的成员关系、项目绑定）。
- 每 5 秒核对一次 `rbac_meta.revision`，有变化就重新加载。本实例的写入立即让快照失效。
- 多副本部署下，一处修改最迟 5 秒在其他副本生效。
- 快照加载失败时继续用上一次成功的快照；从来没有加载成功过则不授予任何 RBAC 访问。
- 内存占用按 20 万成员估算在 30 MB 以内。未匹配的成员不进内存，只在管理页按需分页查询。

## 12. 管理接口

全部在 `/api/rbac` 下，只有已登录的平台管理员可用。

- 开关关闭时，除 `GET /api/rbac/state` 返回 `{enabled:false}` 外，其余一律 404，错误码 `rbac_disabled`。
- 非平台管理员访问返回 403。

| 方法与路径 | 用途 | 主要请求字段 | 主要响应 |
| --- | --- | --- | --- |
| `GET /api/rbac/state` | 开关、来源配置、上次同步结果、数量统计 | — | `enabled`、`authRequired`、`revision`、`source`、`counts` |
| `PUT /api/rbac/source` | 保存同步配置 | `appKey`、`appSecret`、`rootDepartmentId`、`matchBy`、`intervalMinutes` | 同 `state` |
| `POST /api/rbac/sync` | 立即同步，后台执行 | — | 202；正在同步时 409 `rbac_sync_running` |
| `GET /api/rbac/org` | 部门列表（含已停用），带各部门已匹配人数 | — | `departments[]` |
| `GET /api/rbac/org/unmatched` | 未匹配成员，可搜索、分页 | `query`、`offset`、`limit` | `items[]`、`total` |
| `POST /api/rbac/org/identities` | 手工绑定平台账号 | `externalUserId`、`loginName` | — |
| `DELETE /api/rbac/org/identities/:source/:externalUserId` | 解除手工绑定 | — | — |
| `GET /api/rbac/roles` | 角色列表，带成员资料 | — | 角色数组 |
| `POST /api/rbac/roles` | 新建角色 | 名称、说明、权限、数据范围、部门、成员登录名 | 角色 |
| `PUT /api/rbac/roles/:id` | 修改角色 | 同上 | 角色 |
| `DELETE /api/rbac/roles/:id` | 删除角色 | — | — |
| `GET /api/rbac/projects` | 未删除项目及其挂载的部门 | — | 项目数组 |
| `PUT /api/rbac/projects/:id/departments` | 设置项目挂载的部门 | `departmentIds` | — |

响应里永远不返回 AppSecret。AppKey 只返回末 4 位，以及“是否已配置 Secret”。

错误码：

| 状态 | 场景 |
| --- | --- |
| 400 | 参数不合法、角色名称为空、角色没有任何权限或没有分配给任何人 |
| 404 | 开关关闭（`rbac_disabled`）、角色或项目不存在 |
| 409 | 角色名称已存在、同步正在进行（`rbac_sync_running`） |
| 503 | 保存 Secret 时平台没有配置凭据密钥（`credential_key_missing`） |

## 13. 管理界面

入口放在“平台管理”里，新增分区“组织与权限”，下面四个小节：

| 小节 | 内容 |
| --- | --- |
| 同步设置 | 来源表单（AppKey、AppSecret、根部门、匹配方式、同步间隔）、上次同步的时间和结果、未匹配人数、“立即同步”按钮 |
| 组织架构 | 部门树（只读，已停用的置灰标注），各部门人数；未匹配成员列表，可搜索，可为某人绑定平台账号 |
| 角色 | 角色卡片（权限、数据范围、分配给的部门和成员），新建、编辑、删除 |
| 项目范围 | 每个项目挂载的部门；“全员可见”的开放项目单独标注；编辑时用部门树勾选 |

开关未启用或平台未开启登录时，分区里只显示一段说明，告诉管理员需要设置哪个环境变量。

## 14. 安全与运维

- **Secret 加密保存。** 复用平台凭据密钥（`AGENTFLOW_CREDENTIAL_KEYS`），`SetCredentialKeyring` 同时把密钥发给 `RbacRepo`。
- **不会把自己锁在外面。** 环境变量白名单里的平台管理员永远有效，不受 RBAC 影响。出问题时关掉开关重启即回到旧行为。
- **通过角色获得平台管理的人**，权限与现有平台管理员完全相同，包括管理 RBAC 本身。他们不出现在“平台管理员”名单里，在“组织与权限 → 角色”里管理。
- **权限变化的生效时间**：本实例立即，其他副本最迟 5 秒。部门调整、人员离职在下一次同步后生效。
- **审计**：角色和绑定记录最后修改人的用户 ID。

## 15. 部署与启用

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AGENTFLOW_RBAC_ENABLED` | `false` | 设为 `true` 后重启生效 |
| `AGENTFLOW_RBAC_DINGTALK_API_BASE` | `https://oapi.dingtalk.com` | 通讯录接口地址，走代理时覆盖 |
| `AGENTFLOW_RBAC_DINGTALK_TOKEN_URL` | `https://api.dingtalk.com/v1.0/oauth2/accessToken` | 取令牌的地址，走代理时覆盖 |

前提：`AGENTFLOW_AUTH_REQUIRED=true`（没有登录就没有身份，RBAC 无从生效），已配置 `AGENTFLOW_CREDENTIAL_KEYS`。

启用顺序：

1. 钉钉开发者后台创建企业内部应用，开通通讯录读权限，把通讯录可见范围设为要同步的部门。
2. 设置 `AGENTFLOW_RBAC_ENABLED=true`，重启。此时行为与之前完全一致。
3. 平台管理员打开“平台管理 → 组织与权限 → 同步设置”，填入 AppKey 和 AppSecret，点“立即同步”。
4. 在“未匹配成员”里处理匹配不上的人。
5. 在“项目范围”里把项目挂到部门。
6. 在“角色”里建角色。建第一个角色之前，没有人获得任何新访问。

## 16. 验证

自动化测试覆盖（与实施计划的任务一一对应）：

- 权限计算：直接分配与部门分配、下级部门、上下级数据范围、停用部门、权限蕴含、未知权限。
- 落库与匹配：首次同步、变更同步、手工绑定优先、空结果保护、未匹配分页、新账号即时匹配。
- 缓存：revision 变化后重新加载，加载失败时不授予访问。
- 管理员接入：角色授予的平台管理员、关闭开关后恢复原状。
- 权限入口：项目列表、项目目录、项目详情、需求写入、只读角色被拒、关闭开关后无变化。
- 钉钉适配器：用假的钉钉服务验证分页、重试、令牌刷新、规模上限、删除的部门。
- 同步：租约互斥、失败重试间隔、后台循环。
- 管理接口：各路径的正常与拒绝路径。
- 前端：各渲染函数的输出与转义。

**需要在真实环境完成、这里做不了的：** 用公司的钉钉应用做一次真实同步。重点看三件事：应用实际需要的权限名称、`listsub` 与 `department/get` 的返回字段、限流时的错误码。第 17 节列了哪些已经核实、哪些还没有。

## 17. 钉钉接口的核实情况

| 内容 | 状态 |
| --- | --- |
| `topapi/user/listsimple` 的地址、权限要求（通讯录部门成员读权限）、请求字段 `dept_id` / `cursor` / `size`（最大 100）、返回的 `has_more` / `next_cursor` / `list[].userid` / `list[].name`、错误码 400002 / 60003 / 40069 / 40068 / -1 | 已核实，官方文档页完整读取 |
| `listsub` 只返回下一级部门；请求体为 `dept_id` 和 `language`，不分页；返回 `result[].dept_id` / `name` / `parent_id`；权限点 `qyapi_get_department_list` | 来自钉钉文档镜像页和搜索摘要，官方页面未能完整渲染 |
| `department/get` 的地址和用途 | 地址已核实，返回字段按通用约定处理 |
| 限流错误码 90018；令牌响应里的 `expireIn`；令牌失效错误码 40014 / 42001 | 来自官方限流文档摘要和常见约定，需在真实环境确认 |
| 取令牌地址与请求体 | 与仓库现有的钉钉渠道一致（`internal/botinteraction/channel_dingtalk.go`） |

适配器对没有核实的部分都做了容错：令牌失效自动刷新重试一次，未知错误码原样带在错误信息里，不会静默吞掉。

真实环境联调时需要核对的三项：应用实际需要的权限名称；`listsub` 与 `department/get` 的实际返回字段；限流时的实际错误码。

来源：

- [获取部门用户基础信息（官方）](https://open.dingtalk.com/document/app/queries-the-simple-information-of-a-department-user)
- [获取部门列表（官方）](https://open.dingtalk.com/document/development/user-management-acquires-the-list-departments)
- [获取部门列表（文档镜像）](https://dingtalk-8c0f98e2.mintlify.app/zh/open/development/user-management-acquires-the-list-departments)
- [获取部门详情（官方）](https://open.dingtalk.com/document/development/query-department-details0-v2)
- [获取子部门 ID 列表（官方）](https://open.dingtalk.com/document/orgapp-server/obtain-a-sub-department-id-list-v2)
- [调用频次与限流（官方）](https://open.dingtalk.com/document/development/how-to-process-api-throttling-on-the-dingtalk-server)
- [全局错误码（官方）](https://open.dingtalk.com/document/development/server-api-error-codes-1)

## 18. 我替你做的决定

下面这些你没有逐条确认过，是我按“公司内部用、独立于现有框架、部门决定可见范围”定的。读的时候重点看这些。

1. **并集语义。** RBAC 只增加访问，不减少。要限制某个人，仍然用现有的成员管理。这样开关随时可以安全打开。
2. **数据范围以人为中心，并且上级部门的项目对下级开放。** 这是第 6 节的规则，好处是一个“员工”角色覆盖全公司，“全公司共享”不需要额外的范围。
3. **角色分配给部门时包含下级部门。** 组织调整后新增的部门自动被覆盖，不需要改角色。只想给部门负责人时，用“指定成员”。
4. **`platform.admin` 等同现有平台管理员。** 没有做更细的平台功能拆分。
5. **项目可写只管内容。** 不含项目设置、成员、删除、入项审批。
6. **同步是全量快照加数据库租约。** 没有做增量同步和钉钉事件订阅。
7. **第一版只做钉钉。** 企微、飞书留了接口。
8. **管理入口放在“平台管理”里。** 没有做独立页面。
9. **不做的：** `none` 数据范围、自定义部门范围、限制“谁能新建项目”。权限目录和数据范围都可以以后加。

留给实施者决定的：错误文案的措辞、列长度、测试用例的组织方式、样式细节。

## 19. 以后可以加的

- 企微、飞书通讯录适配器（实现 `Source` 即可）。
- 自定义部门范围、按角色的“可新建项目”。
- 钉钉通讯录变更事件推送，替代全量同步。
