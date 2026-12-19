#!/usr/bin/env node
import assert from 'node:assert/strict';

// ════════════════════════════════════════════════════════════════════════
//  wan-probe.mjs —— 用公网地址探活
//
//  【问题】
//    当两个节点处在不同局域网网段（如 192.168.1.x 与 192.168.0.x）时，
//    局域网直连必不通：UDP 局域网广播心跳收不到，HTTP /node/hello 也连不上
//    对方的局域网地址。即使节点已有公网地址（wanUrl），若没有代码主动
//    GET <wanUrl>/state，对端就会一直显示离线。
//
//  【本模块做什么】
//    对每个「有 wanUrl」的节点定期 GET <wanUrl>/state：
//      · 成功 ⇒ 刷新 lastSeen、置 online=true、标 link='wan'、顺手学它的 nodes 列表
//      · 失败 ⇒ 只记 wanReach=false，**不**把它判死（局域网可能还通）
//
//  【判定纪律】
//    · 绝不因为公网探活失败就把节点判离线 —— 只有「局域网 + 公网都不通」才离线。
//    · 绝不编造数据：探不到就写 null / 保留旧值。
//    · 只读：只发 GET，不 POST 任何东西。
//
//  零依赖：只用 node 内置 http / https。
// ════════════════════════════════════════════════════════════════════════

import http from 'node:http';
import https from 'node:https';

/** 探活默认超时：cloudflared quick tunnel 首字节实测 1.1~3.4s，给足 8s */
const DEFAULT_TIMEOUT_MS = 8_000;

/**
 * GET 一个 URL，返回 { ok, status, json, error, ms }。永不抛。
 * @param {string} url
 * @param {{ timeoutMs?: number, agent?: object }} [o]
 */
function probeJson(url, { timeoutMs = DEFAULT_TIMEOUT_MS, agent } = {}) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let done = false;
    const fin = (r) => { if (!done) { done = true; resolve({ ...r, ms: Date.now() - t0 }); } };

    let u;
    try { u = new URL(url); } catch (e) { return fin({ ok: false, status: 0, json: null, error: 'URL 非法：' + e.message }); }

    const lib = u.protocol === 'https:' ? https : http;
    let req;
    try {
      req = lib.request({
        host: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: (u.pathname || '/') + (u.search || ''),
        method: 'GET',
        timeout: timeoutMs,
        agent,
        headers: { accept: 'application/json' },
      }, (res) => {
        let buf = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { buf += c; if (buf.length > 4_000_000) { res.destroy(); fin({ ok: false, status: res.statusCode, json: null, error: '响应过大' }); } });
        res.on('end', () => {
          if (done) return;
          const status = res.statusCode ?? 0;
          if (status < 200 || status >= 300) {
            return fin({ ok: false, status, json: null, error: `HTTP ${status}` });
          }
          let json = null;
          try { json = JSON.parse(buf); } catch { return fin({ ok: false, status, json: null, error: '响应不是 JSON' }); }
          fin({ ok: true, status, json, error: null });
        });
        res.on('error', (e) => fin({ ok: false, status: res.statusCode ?? 0, json: null, error: e.message }));
      });
    } catch (e) {
      return fin({ ok: false, status: 0, json: null, error: '请求构造失败：' + e.message });
    }

    req.on('timeout', () => { try { req.destroy(); } catch {} fin({ ok: false, status: 0, json: null, error: `超时（${timeoutMs}ms）` }); });
    req.on('error', (e) => fin({ ok: false, status: 0, json: null, error: e.code ? `${e.code} ${e.message}` : e.message }));
    req.end();
  });
}

/**
 * 探一个节点的公网地址。
 *
 * @param {object} n 节点记录 { id, wanUrl }
 * @param {{ timeoutMs?: number, path?: string }} [o]
 * @returns {Promise<{ id:string, wanUrl:string, reachable:boolean, status:number, node_id:string|null, error:string|null, ms:number, at:number, state:object|null }>}
 */
async function probeWanNode(n, { timeoutMs = DEFAULT_TIMEOUT_MS, path = '/state' } = {}) {
  const id = String(n?.id ?? '');
  const wanUrl = String(n?.wanUrl ?? '').replace(/\/+$/, '');
  const at = Date.now();

  if (!wanUrl || !/^https?:\/\//i.test(wanUrl)) {
    return { id, wanUrl: wanUrl || null, reachable: false, status: 0, node_id: null,
             error: wanUrl ? '不是 http(s) 地址' : '没有 wanUrl', ms: 0, at, state: null };
  }

  const r = await probeJson(wanUrl + path, { timeoutMs });
  // 诚实：必须确认对方自报的 node_id 就是我们以为的那台，否则地址被别的设备复用
  const selfId = r.json?.node_id ?? null;
  const idMatches = selfId != null && (selfId === id || !id);

  return {
    id, wanUrl,
    reachable: r.ok && idMatches,
    status: r.status,
    node_id: selfId,
    error: r.ok ? (idMatches ? null : `node_id 不符：对方自称 ${selfId}，本机记的是 ${id}`) : r.error,
    ms: r.ms,
    at,
    state: r.ok ? r.json : null,
  };
}

/**
 * 一轮探活：并发探所有带 wanUrl 的节点。
 *
 * @param {Iterable<object>} nodes
 * @param {{ timeoutMs?: number, concurrency?: number, skip?: (n:object)=>boolean }} [o]
 */
async function probeAllWanNodes(nodes, { timeoutMs = DEFAULT_TIMEOUT_MS, concurrency = 4, skip } = {}) {
  const list = [...nodes].filter((n) => n && String(n.wanUrl ?? '').trim() && !(skip && skip(n)));
  const out = [];
  let i = 0;
  const worker = async () => {
    while (i < list.length) {
      const n = list[i++];
      out.push(await probeWanNode(n, { timeoutMs }));
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, list.length)) }, worker));
  return out;
}

/**
 * 把探活结果落到节点记录上（纯函数，方便单测）。
 *
 * 规则：
 *   · reachable=true  ⇒ lastSeen=at、online=true、link='wan'、wanReach=true
 *   · reachable=false ⇒ 只写 wanReach=false / wanReachError，**不动** lastSeen / online
 *
 * @param {object} n       节点记录（原地改）
 * @param {object} probe   probeWanNode 的返回值
 * @returns {object}       改后的 n
 */
function applyWanProbe(n, probe) {
  if (!n || !probe) return n;
  n.wanProbeAt = probe.at;
  n.wanProbeMs = probe.ms;
  if (probe.reachable) {
    n.lastSeen = probe.at;
    n.online = true;
    n.link = 'wan';
    n.wanReach = true;
    n.wanReachError = null;
    n.wanOnly = !n.addr || isUnroutableLanAddr(n.addr);
  } else {
    n.wanReach = false;
    n.wanReachError = probe.error ?? '探活失败';
    // ★ 关键：公网探不到**不等于**离线 —— 局域网可能还通着
  }
  return n;
}

/** 局域网 addr 是否「必然不可用」（空 / 回环 / 链路本地） */
function isUnroutableLanAddr(addr) {
  const a = String(addr ?? '').trim();
  if (!a) return true;
  if (a === '::1' || a === 'localhost') return true;
  if (/^127\./.test(a)) return true;
  if (/^169\.254\./.test(a)) return true;
  return false;
}

/**
 * 综合在线判定：局域网心跳 **或** 公网探活，任一新鲜即在线。
 *
 * 这是修掉「node-a 明明公网活着却显示离线」的核心判据。
 *
 * @param {object} n
 * @param {{ now?: number, ttlMs?: number }} [o]
 */
function isOnline(n, { now = Date.now(), ttlMs = 90_000 } = {}) {
  if (n?.local) return true;
  const seen = Number(n?.lastSeen) || 0;
  const hbFresh = seen > 0 && (now - seen) < ttlMs;
  if (hbFresh && n?.online !== false) return true;
  // 局域网心跳不新鲜，但公网最近探活成功
  if (n?.wanReach === true && Number(n?.wanProbeAt) > 0 && (now - Number(n.wanProbeAt)) < ttlMs * 2) return true;
  return false;
}

/**
 * 该走哪条链路连这台设备。
 * @returns {{ link: 'lan'|'wan'|'none', base: string|null, why: string }}
 */
function preferredLink(n) {
  const lanOk = !isUnroutableLanAddr(n?.addr);
  const wanOk = !!String(n?.wanUrl ?? '').trim();
  const wanReach = n?.wanReach === true;
  const port = Number(n?.httpPort ?? n?.http_port) || 47902;

  if (wanReach && wanOk) {
    // 公网实测可达 ⇒ 优先公网（跨网段时局域网地址是死的）
    if (!lanOk) return { link: 'wan', base: String(n.wanUrl).replace(/\/+$/, ''), why: '无局域网地址' };
    return { link: 'wan', base: String(n.wanUrl).replace(/\/+$/, ''), why: '公网探活成功' };
  }
  if (lanOk) {
    return { link: 'lan', base: `http://${n.addr}${n.addr.includes(':') ? '' : ':' + port}`, why: wanOk ? '公网未探通，退回局域网' : '只有局域网地址' };
  }
  if (wanOk) return { link: 'wan', base: String(n.wanUrl).replace(/\/+$/, ''), why: '局域网地址不可用，赌公网' };
  return { link: 'none', base: null, why: '既无局域网地址也无公网地址' };
}

// ===== embedded tests =====
// 纯 JS 单测：node net-identity/wan-probe.test.mjs
// 探活部分用本地假 HTTP 服务（127.0.0.1 随机端口），不打真公网。


let pass = 0, fail = 0;
const failures = [];
async function test(name, fn) {
  try { await fn(); pass++; console.log(`  ✓ ${name}`); }
  catch (e) { fail++; failures.push({ name, err: e }); console.log(`  ✗ ${name}\n      ${e.message}`); }
}

function serve(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => resolve({ srv, base: `http://127.0.0.1:${srv.address().port}` }));
  });
}

const stateBody = (id, extra = {}) => JSON.stringify({
  node_id: id, epoch: 1, nodes: [{ id, addr: '192.168.1.17', online: true }], tasks: 0, plan_current: null, ...extra,
});

console.log('\n[1] probeJson 基本行为');

await test('200 + JSON → ok', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"node_id":"node-a"}'); });
  const r = await probeJson(base + '/state');
  assert.equal(r.ok, true);
  assert.equal(r.json.node_id, 'node-a');
  srv.close();
});

await test('401 → 不 ok，带 status', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(401); res.end('{"ok":false,"error":"missing_token"}'); });
  const r = await probeJson(base + '/state');
  assert.equal(r.ok, false);
  assert.equal(r.status, 401);
  assert.match(r.error, /401/);
  srv.close();
});

await test('非 JSON → 不 ok', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(200); res.end('<html>hi</html>'); });
  const r = await probeJson(base + '/state');
  assert.equal(r.ok, false);
  assert.match(r.error, /不是 JSON/);
  srv.close();
});

await test('连接被拒 → 不 ok，不抛', async () => {
  const r = await probeJson('http://127.0.0.1:1/state', { timeoutMs: 2000 });
  assert.equal(r.ok, false);
  assert.equal(r.status, 0);
  assert.ok(r.error);
});

await test('URL 非法 → 不 ok，不抛', async () => {
  const r = await probeJson('not a url');
  assert.equal(r.ok, false);
  assert.match(r.error, /URL 非法/);
});

await test('超时 → 不 ok', async () => {
  const { srv, base } = await serve(() => { /* 故意不回 */ });
  const r = await probeJson(base + '/state', { timeoutMs: 300 });
  assert.equal(r.ok, false);
  assert.match(r.error, /超时/);
  srv.close();
});

console.log('\n[2] probeWanNode 身份校验');

await test('对方 node_id 与本机记录一致 → reachable', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(stateBody('win-node-a')); });
  const r = await probeWanNode({ id: 'win-node-a', wanUrl: base });
  assert.equal(r.reachable, true);
  assert.equal(r.node_id, 'win-node-a');
  assert.equal(r.error, null);
  srv.close();
});

await test('对方 node_id 不符 → 不 reachable（地址被复用/串号）', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(stateBody('someone-else')); });
  const r = await probeWanNode({ id: 'win-node-a', wanUrl: base });
  assert.equal(r.reachable, false);
  assert.match(r.error, /node_id 不符/);
  srv.close();
});

await test('没有 wanUrl → 不 reachable，不发请求', async () => {
  const r = await probeWanNode({ id: 'x', wanUrl: '' });
  assert.equal(r.reachable, false);
  assert.match(r.error, /没有 wanUrl/);
});

await test('wanUrl 尾部斜杠被容忍', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(stateBody('a')); });
  const r = await probeWanNode({ id: 'a', wanUrl: base + '/' });
  assert.equal(r.reachable, true);
  srv.close();
});

console.log('\n[3] applyWanProbe 落库规则');

await test('探活成功 ⇒ 刷新 lastSeen + online + link=wan', () => {
  const n = { id: 'node-a', addr: '192.168.1.17', online: false, lastSeen: 1000 };
  applyWanProbe(n, { id: 'node-a', reachable: true, at: 999_000, ms: 120, error: null });
  assert.equal(n.lastSeen, 999_000);
  assert.equal(n.online, true);
  assert.equal(n.link, 'wan');
  assert.equal(n.wanReach, true);
  assert.equal(n.wanOnly, false, '有局域网地址 ⇒ 不标 wanOnly');
});

await test('★ 探活失败绝不动 lastSeen / online（局域网可能还通）', () => {
  const n = { id: 'node-a', addr: '192.168.1.17', online: true, lastSeen: 5000 };
  applyWanProbe(n, { id: 'node-a', reachable: false, at: 999_000, ms: 8000, error: '超时' });
  assert.equal(n.lastSeen, 5000, 'lastSeen 不能被失败探活覆盖');
  assert.equal(n.online, true, 'online 不能被失败探活改掉');
  assert.equal(n.wanReach, false);
  assert.equal(n.wanReachError, '超时');
});

await test('无局域网地址 + 探活成功 ⇒ wanOnly=true', () => {
  const n = { id: 'x', addr: '', online: false, lastSeen: 0 };
  applyWanProbe(n, { id: 'x', reachable: true, at: 2000, ms: 50, error: null });
  assert.equal(n.wanOnly, true);
});

await test('回环 addr + 探活成功 ⇒ wanOnly=true', () => {
  const n = { id: 'x', addr: '127.0.0.1', online: false, lastSeen: 0 };
  applyWanProbe(n, { id: 'x', reachable: true, at: 2000, ms: 50, error: null });
  assert.equal(n.wanOnly, true);
});

console.log('\n[4] isOnline：局域网或公网任一新鲜即在线');

await test('局域网心跳新鲜 ⇒ 在线', () => {
  const now = 100_000;
  assert.equal(isOnline({ lastSeen: now - 1000, online: true }, { now }), true);
});

await test('★ 复刻实测：局域网心跳过期但公网探活成功 ⇒ 在线', () => {
  const now = 100_000;
  const n = { id: 'node-a', lastSeen: now - 2_000_000, online: false, wanReach: true, wanProbeAt: now - 5000 };
  assert.equal(isOnline(n, { now }), true, '这就是 node-a 现在被误判离线的场景');
});

await test('局域网与公网都不新鲜 ⇒ 离线', () => {
  const now = 100_000;
  const n = { id: 'node-a', lastSeen: now - 2_000_000, online: false, wanReach: true, wanProbeAt: now - 999_999 };
  assert.equal(isOnline(n, { now }), false);
});

await test('公网探活失败 ⇒ 不因此在线', () => {
  const now = 100_000;
  const n = { id: 'node-a', lastSeen: now - 2_000_000, online: false, wanReach: false, wanProbeAt: now - 1000 };
  assert.equal(isOnline(n, { now }), false);
});

await test('本机永远在线', () => {
  assert.equal(isOnline({ local: true, lastSeen: 0 }, { now: 1e12 }), true);
});

console.log('\n[5] preferredLink 选路');

await test('公网探活成功 + 无局域网地址 ⇒ 走公网', () => {
  const r = preferredLink({ addr: '', wanUrl: 'https://a.example.com', wanReach: true });
  assert.equal(r.link, 'wan');
  assert.equal(r.base, 'https://a.example.com');
});

await test('★ 复刻实测：node-a 旧网段 addr + 公网探活成功 ⇒ 走公网', () => {
  const r = preferredLink({ addr: '192.168.1.17', httpPort: 47904, wanUrl: 'https://node-a.example.com', wanReach: true });
  assert.equal(r.link, 'wan');
  assert.equal(r.base, 'https://node-a.example.com');
});

await test('公网没探通 + 有局域网地址 ⇒ 退回局域网', () => {
  const r = preferredLink({ addr: '192.168.0.103', httpPort: 47905, wanUrl: 'https://a.example.com', wanReach: false });
  assert.equal(r.link, 'lan');
  assert.equal(r.base, 'http://192.168.0.103:47905');
});

await test('只有局域网地址 ⇒ 局域网', () => {
  const r = preferredLink({ addr: '192.168.0.103', httpPort: 47902 });
  assert.equal(r.link, 'lan');
  assert.equal(r.base, 'http://192.168.0.103:47902');
});

await test('两者都无 ⇒ none', () => {
  const r = preferredLink({ addr: '', wanUrl: '' });
  assert.equal(r.link, 'none');
  assert.equal(r.base, null);
});

await test('IPv6 局域网地址不拼端口', () => {
  const r = preferredLink({ addr: '2408:8340::1', httpPort: 47902 });
  assert.equal(r.base, 'http://2408:8340::1');
});

await test('isUnroutableLanAddr 判定', () => {
  assert.equal(isUnroutableLanAddr(''), true);
  assert.equal(isUnroutableLanAddr('127.0.0.1'), true);
  assert.equal(isUnroutableLanAddr('::1'), true);
  assert.equal(isUnroutableLanAddr('169.254.1.1'), true);
  assert.equal(isUnroutableLanAddr('192.168.0.103'), false);
});

console.log('\n[6] probeAllWanNodes 并发');

await test('并发探多台，没 wanUrl 的被跳过', async () => {
  const { srv, base } = await serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(stateBody('node-a')); });
  const nodes = [
    { id: 'node-a', wanUrl: base },
    { id: 'no-wan', wanUrl: '' },
    { id: 'bad', wanUrl: 'http://127.0.0.1:1' },
  ];
  const rs = await probeAllWanNodes(nodes, { timeoutMs: 2000 });
  assert.equal(rs.length, 2, '只探有 wanUrl 的');
  assert.equal(rs.find((r) => r.id === 'node-a').reachable, true);
  assert.equal(rs.find((r) => r.id === 'bad').reachable, false);
  srv.close();
});

await test('skip 回调能排除本机', async () => {
  const nodes = [{ id: 'self', wanUrl: 'http://127.0.0.1:1', local: true }, { id: 'other', wanUrl: 'http://127.0.0.1:1' }];
  const rs = await probeAllWanNodes(nodes, { timeoutMs: 1500, skip: (n) => n.local === true });
  assert.equal(rs.length, 1);
  assert.equal(rs[0].id, 'other');
});

console.log(`\n${'─'.repeat(60)}`);
console.log(`通过 ${pass} · 失败 ${fail}`);
if (fail) {
  console.log('\n失败明细：');
  for (const f of failures) console.log(`  ✗ ${f.name}\n    ${f.err.stack?.split('\n').slice(0, 4).join('\n    ')}`);
  process.exit(1);
}
console.log('全绿');
