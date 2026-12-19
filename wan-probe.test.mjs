// 纯 JS 单测：node net-identity/wan-probe.test.mjs
// 探活部分用本地假 HTTP 服务（127.0.0.1 随机端口），不打真公网。
import assert from 'node:assert/strict';
import http from 'node:http';

import {
  probeJson,
  probeWanNode,
  probeAllWanNodes,
  applyWanProbe,
  isOnline,
  isUnroutableLanAddr,
  preferredLink,
} from './wan-probe.mjs';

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
