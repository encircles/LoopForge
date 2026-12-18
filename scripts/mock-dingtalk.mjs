#!/usr/bin/env node
// Mock DingTalk contact server for exercising organization RBAC locally.
// It serves the four endpoints the sync adapter calls (token, department/get,
// department/listsub, user/listsimple) with a fictional organization, so the
// real sync path can run without company credentials:
//
//   node scripts/mock-dingtalk.mjs [--port 18091]
//
// Point the platform at it and restart:
//   AGENTFLOW_RBAC_DINGTALK_API_BASE=http://127.0.0.1:18091
//   AGENTFLOW_RBAC_DINGTALK_TOKEN_URL=http://127.0.0.1:18091/v1.0/oauth2/accessToken
// then enter any AppKey/AppSecret under Platform → Organization & roles and
// start a sync. Member ids that equal a platform login match automatically
// (demo-owner is prematched by the test seed); ids that do not stay unmatched.
//
// Levers for demos:
//   MOCK_HIDE_DEPTS=5,6   departments 5 and 6 vanish from the next sync, so
//                         they show up as inactive (已停用) in the UI.
//   MOCK_DELAY_MS=300     slow every answer down, to watch the sync run.
// Data is fictional; nothing here contacts the real DingTalk.
import http from 'node:http';
import querystring from 'node:querystring';

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const at = args.indexOf(name);
  return at >= 0 && args[at + 1] ? args[at + 1] : fallback;
};
const port = Number(flag('--port', process.env.MOCK_PORT || 18091));
// Bind 0.0.0.0 when the platform runs in a compose container: it reaches the
// host through host.docker.internal, which lands on the host's gateway
// address, not on 127.0.0.1.
const host = flag('--host', process.env.MOCK_HOST || '127.0.0.1');
const delay = Number(process.env.MOCK_DELAY_MS || 0);

// 示例组织：id 1 为根部门。members 是 [userid, 姓名] 列表。
const ORG = {
  id: 1, name: '示例公司',
  children: [
    { id: 2, name: '研发中心', children: [
      { id: 3, name: '平台组', members: [
        ['demo-owner', '项目负责人'],
        ['u-alice', 'Alice 王'],
        ['u-bob', 'Bob 李'],
        ['u-zhangsan', '张三'],
        ...Array.from({length: 116}, (_, i) => {
          const n = String(i + 1).padStart(3, '0');
          return [`u-auto-${n}`, `自动成员${n}`];
        }),
      ]},
      { id: 4, name: '测试组', members: [
        ['u-carol', 'Carol 赵'],
        ['u-dave', 'Dave 刘'],
      ]},
    ]},
    { id: 5, name: '财务部', members: [
      ['u-frank', 'Frank 钱'],
      ['u-bob', 'Bob 李'],
    ]},
    { id: 6, name: '市场部', members: [
      ['u-grace', 'Grace 孙'],
    ]},
  ],
};

const hide = new Set((process.env.MOCK_HIDE_DEPTS || '').split(',').map(s => s.trim()).filter(Boolean).map(Number));
const departments = new Map();
function walk(node, parentId) {
  if (hide.has(node.id)) return;
  departments.set(node.id, {dept_id: node.id, name: node.name, parent_id: parentId, members: node.members || []});
  for (const child of node.children || []) walk(child, node.id);
}
walk(ORG, 0);

const tokens = new Set();
let tokenSeq = 0;

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function readBody(req) {
  let raw = '';
  for await (const chunk of req) raw += chunk;
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    return querystring.parse(raw);
  }
}

function send(res, payload, status = 200) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {'Content-Type': 'application/json; charset=utf-8'});
  res.end(body);
}

// contact 风格的应答：{errcode, errmsg, result}。token 缺失或未知返回 40014，
// 让真实适配器走一次刷新令牌重试。
function reply(res, result, errcode = 0, errmsg = 'ok') {
  send(res, {errcode, errmsg, result});
}

const server = http.createServer(async (req, res) => {
  if (delay > 0) await sleep(delay);
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && url.pathname === '/healthz') {
    send(res, {ok: true, departments: departments.size});
    return;
  }

  // 签发令牌。任何非空 AppKey/AppSecret 都收，方便本地试验。
  if (url.pathname === '/v1.0/oauth2/accessToken') {
    const body = await readBody(req);
    if (!body.appKey || !body.appSecret) {
      send(res, {code: 'InvalidAuthentication', message: 'appKey 和 appSecret 必填'}, 400);
      return;
    }
    const token = `mock-token-${++tokenSeq}`;
    tokens.add(token);
    send(res, {accessToken: token, expireIn: 7200});
    return;
  }

  const token = url.searchParams.get('access_token') || '';
  if (!tokens.has(token)) {
    reply(res, null, 40014, '不合法的access_token');
    return;
  }
  const body = await readBody(req);
  const deptId = Number(body.dept_id);

  if (url.pathname === '/topapi/v2/department/get') {
    const department = departments.get(deptId);
    if (!department) {
      reply(res, null, 60003, '未找到对应部门');
      return;
    }
    reply(res, {dept_id: department.dept_id, name: department.name, parent_id: department.parent_id || undefined});
    return;
  }

  if (url.pathname === '/topapi/v2/department/listsub') {
    const children = [];
    if (departments.has(deptId)) {
      for (const department of departments.values()) {
        if (department.parent_id === deptId) {
          children.push({dept_id: department.dept_id, name: department.name, parent_id: department.parent_id, create_dept_group: false, auto_add_user: false});
        }
      }
    }
    reply(res, children);
    return;
  }

  if (url.pathname === '/topapi/user/listsimple') {
    const department = departments.get(deptId);
    if (!department) {
      reply(res, null, 60003, '未找到对应部门');
      return;
    }
    const size = Math.min(Math.max(Number(body.size) || 100, 1), 100);
    const cursor = Math.max(Number(body.cursor) || 0, 0);
    const page = department.members.slice(cursor, cursor + size);
    const next = cursor + size;
    reply(res, {
      has_more: next < department.members.length,
      next_cursor: next,
      list: page.map(([userid, name]) => ({userid, name})),
    });
    return;
  }

  reply(res, null, 404, `未知接口 ${url.pathname}`);
});

server.listen(port, host, () => {
  const {address, port} = server.address();
  console.log(`mock-dingtalk listening on ${address}:${port}`);
  console.log(`departments: ${departments.size}, members: ${[...departments.values()].reduce((sum, d) => sum + d.members.length, 0)}`);
  if (hide.size) console.log(`hiding departments: ${[...hide].join(',')}`);
});
