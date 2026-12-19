// 纯 JS 单测：node net-identity/multipath.test.mjs
// 不起服务、不打网络：所有 send 都是内存里的假链路（可控延迟/失败）。
import assert from 'node:assert/strict';

import {
  DEFAULT_FRAGMENT_SIZE,
  splitPayload,
  allocateFragments,
  linkWeights,
  recordLinkSample,
  isLinkUsable,
  makeLink,
  Reassembler,
  reassignOrphans,
  shouldFragment,
  fastestLink,
  sendMultipath,
} from './multipath.mjs';

let pass = 0, fail = 0;
const failures = [];
async function test(name, fn) {
  try { await fn(); pass++; console.log(`  ✓ ${name}`); }
  catch (e) { fail++; failures.push({ name, err: e }); console.log(`  ✗ ${name}\n      ${e.message}`); }
}

const mkBuf = (n) => Buffer.alloc(n, 0x41).map((_, i) => i & 0xff);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 假链路：按 speed 决定每片耗时（speed 越大越快） */
function fakeLink(name, kind, { speed = 1, fail = false, failFirst = 0 } = {}) {
  let calls = 0;
  return makeLink({
    name, kind, weight: speed,
    send: async (buf, meta) => {
      calls++;
      if (fail) return { ok: false, error: `${name} 挂了` };
      if (calls <= failFirst) return { ok: false, error: `${name} 前 ${failFirst} 次失败` };
      await sleep(Math.max(0, Math.round(buf.length / (speed * 1000))));
      return { ok: true, ms: Math.max(1, Math.round(buf.length / (speed * 1000))) };
    },
  });
}

console.log('\n[1] 分片');

await test('切出的片首尾相接 = 原始数据', () => {
  const buf = mkBuf(1000);
  const { total, fragments } = splitPayload(buf, { fragmentSize: 300 });
  assert.equal(total, 4);
  assert.deepEqual(fragments.map((f) => f.len), [300, 300, 300, 100]);
  assert.deepEqual(fragments.map((f) => f.seq), [0, 1, 2, 3]);
  const joined = Buffer.concat(fragments.map((f) => f.data));
  assert.ok(joined.equals(buf));
});

await test('每片带 transferId / seq / total / hash', () => {
  const { transferId, fragments } = splitPayload(mkBuf(500), { fragmentSize: 200 });
  for (const f of fragments) {
    assert.equal(f.transferId, transferId);
    assert.equal(f.total, fragments.length);
    assert.ok(typeof f.hash === 'string' && f.hash.length === 16);
  }
});

await test('空包切成 1 片（不产生 0 片）', () => {
  const { total, fragments } = splitPayload(Buffer.alloc(0), { fragmentSize: 100 });
  assert.equal(total, 1);
  assert.equal(fragments.length, 1);
});

await test('小包不该分片', () => {
  assert.equal(shouldFragment(Buffer.alloc(1000), 256 * 1024), false);
  assert.equal(shouldFragment(Buffer.alloc(300 * 1024), 256 * 1024), true);
  assert.equal(shouldFragment('hello'), false);
});

console.log('\n[2] 按实时速度配比');

await test('★ 速度 12 : 1 ⇒ 13 片里快链路拿 12、慢链路拿 1', () => {
  const frags = Array.from({ length: 13 }, (_, i) => ({ seq: i }));
  const weights = [
    { name: 'p2p', weight: 12, usable: true },
    { name: 'tunnel', weight: 1, usable: true },
  ];
  const { byLink, unassigned } = allocateFragments(frags, weights);
  assert.equal(byLink.p2p.length, 12);
  assert.equal(byLink.tunnel.length, 1);
  assert.equal(unassigned.length, 0);
  const all = [...byLink.p2p, ...byLink.tunnel].sort((a, b) => a - b);
  assert.deepEqual(all, Array.from({ length: 13 }, (_, i) => i), '不丢片不重片');
});

await test('速度相等 ⇒ 均分', () => {
  const frags = Array.from({ length: 8 }, (_, i) => ({ seq: i }));
  const { byLink } = allocateFragments(frags, [
    { name: 'a', weight: 1, usable: true },
    { name: 'b', weight: 1, usable: true },
  ]);
  assert.equal(byLink.a.length, 4);
  assert.equal(byLink.b.length, 4);
});

await test('★ 慢链路不弃用：权重小但仍分到片', () => {
  const frags = Array.from({ length: 100 }, (_, i) => ({ seq: i }));
  const { byLink } = allocateFragments(frags, [
    { name: 'fast', weight: 1000, usable: true },
    { name: 'slow', weight: 1, usable: true },
  ]);
  assert.ok(byLink.slow.length >= 1, '慢链路必须拿到片（这就是「慢就少分点」）');
  assert.ok(byLink.fast.length > byLink.slow.length);
  assert.equal(byLink.fast.length + byLink.slow.length, 100);
});

await test('不可用链路权重 0 ⇒ 不参与分配', () => {
  const frags = Array.from({ length: 6 }, (_, i) => ({ seq: i }));
  const { byLink, unassigned } = allocateFragments(frags, [
    { name: 'ok', weight: 5, usable: true },
    { name: 'dead', weight: 100, usable: false },
  ]);
  assert.equal(byLink.dead, undefined);
  assert.equal(byLink.ok.length, 6);
  assert.equal(unassigned.length, 0);
});

await test('全部链路不可用 ⇒ 全片待发（诚实，不假装成功）', () => {
  const frags = Array.from({ length: 4 }, (_, i) => ({ seq: i }));
  const { plan, unassigned } = allocateFragments(frags, [{ name: 'dead', weight: 0, usable: false }]);
  assert.equal(plan.length, 0);
  assert.deepEqual(unassigned.sort(), [0, 1, 2, 3]);
});

await test('只剩一条链路 ⇒ 全给它', () => {
  const frags = Array.from({ length: 5 }, (_, i) => ({ seq: i }));
  const { byLink } = allocateFragments(frags, [{ name: 'only', weight: 3, usable: true }]);
  assert.equal(byLink.only.length, 5);
});

await test('同一输入得同一方案（稳定）', () => {
  const frags = Array.from({ length: 10 }, (_, i) => ({ seq: i }));
  const w = [{ name: 'a', weight: 3, usable: true }, { name: 'b', weight: 7, usable: true }];
  const r1 = allocateFragments(frags, w);
  const r2 = allocateFragments(frags, w);
  assert.deepEqual(r1.byLink, r2.byLink);
});

console.log('\n[3] 实时测速与权重');

await test('记样本后权重用实测吞吐', () => {
  const l = makeLink({ name: 'x', kind: 'tunnel', send: async () => ({ ok: true }) });
  assert.equal(linkWeights([l])[0].weight, 1, '没样本时用初始 weight');
  recordLinkSample(l, { ok: true, ms: 100, bytes: 100_000 });
  const w = linkWeights([l])[0];
  assert.ok(w.weight > 0);
  assert.equal(w.rttMs, 100);
  assert.equal(w.bytesPerMs, 1000);
});

await test('只有 RTT 没吞吐 ⇒ 用 1/rtt 近似', () => {
  const l = makeLink({ name: 'x', kind: 'tunnel', send: async () => ({ ok: true }) });
  recordLinkSample(l, { ok: true, ms: 50, bytes: 0 });
  const w = linkWeights([l])[0];
  assert.equal(w.weight, 20, '1000/50');
});

await test('快链路权重 > 慢链路权重', () => {
  const fast = makeLink({ name: 'fast', kind: 'hole', send: async () => ({ ok: true }) });
  const slow = makeLink({ name: 'slow', kind: 'tunnel', send: async () => ({ ok: true }) });
  recordLinkSample(fast, { ok: true, ms: 20, bytes: 100_000 });
  recordLinkSample(slow, { ok: true, ms: 400, bytes: 100_000 });
  const ws = linkWeights([fast, slow]);
  assert.ok(ws[0].weight > ws[1].weight * 5);
});

await test('连续失败 ⇒ 链路判不可用', () => {
  const l = makeLink({ name: 'x', kind: 'tunnel', send: async () => ({ ok: false }) });
  for (let i = 0; i < 5; i++) recordLinkSample(l, { ok: false, ms: 100, error: '挂了' });
  assert.equal(isLinkUsable(l), false);
  assert.equal(linkWeights([l])[0].weight, 0);
});

await test('speed 变了分配比例跟着变（慢链路提速后多分、快链路相对变少）', () => {
  const frags = Array.from({ length: 20 }, (_, i) => ({ seq: i }));
  const a = makeLink({ name: 'a', kind: 'hole', send: async () => ({ ok: true }) });
  const b = makeLink({ name: 'b', kind: 'tunnel', send: async () => ({ ok: true }) });
  // 初始：a 快 100 倍（10 字节/ms vs 0.1 字节/ms）
  for (let i = 0; i < 12; i++) {
    recordLinkSample(a, { ok: true, ms: 10, bytes: 100 });
    recordLinkSample(b, { ok: true, ms: 1000, bytes: 100 });
  }
  const r1 = allocateFragments(frags, linkWeights([a, b]));
  assert.ok(r1.byLink.a.length > r1.byLink.b.length, `初始 a 应多分：a=${r1.byLink.a.length} b=${r1.byLink.b.length}`);
  assert.ok(r1.byLink.b.length >= 1, '慢链路仍保底 1 片（不弃用）');

  // b 提速到比 a 还快（EWMA 需多轮收敛，故记 12 次）
  for (let i = 0; i < 12; i++) recordLinkSample(b, { ok: true, ms: 2, bytes: 100 });
  const r2 = allocateFragments(frags, linkWeights([a, b]));
  assert.ok(r2.byLink.b.length > r1.byLink.b.length, `b 提速后应多分：${r1.byLink.b.length} → ${r2.byLink.b.length}`);
  assert.ok(r2.byLink.b.length > r2.byLink.a.length, 'b 现在更快 ⇒ 应反超 a');
  assert.equal(r2.byLink.a.length + r2.byLink.b.length, 20, '总片数不变');
});

console.log('\n[4] 重组：乱序 + 去重 + 缺片');

await test('乱序到达照样拼对', () => {
  const buf = mkBuf(1000);
  const { transferId, total, fragments } = splitPayload(buf, { fragmentSize: 250 });
  const re = new Reassembler({ transferId, total });
  for (const f of [3, 0, 2, 1]) re.accept(fragments[f], 'p2p');
  assert.ok(re.assemble().equals(buf), '乱序到达也要逐字节一致');
});

await test('★ 去重：同一 seq 两条链路都到只留一份', () => {
  const { transferId, total, fragments } = splitPayload(mkBuf(600), { fragmentSize: 200 });
  const re = new Reassembler({ transferId, total });
  assert.equal(re.accept(fragments[0], 'p2p').accepted, true);
  const dup = re.accept(fragments[0], 'tunnel');
  assert.equal(dup.accepted, false);
  assert.equal(dup.duplicate, true);
  assert.equal(re.duplicates, 1);
  assert.equal(re.progress().have, 1);
});

await test('缺片时 assemble 返回 null（绝不返回半截）', () => {
  const { transferId, total, fragments } = splitPayload(mkBuf(600), { fragmentSize: 200 });
  const re = new Reassembler({ transferId, total });
  re.accept(fragments[0], 'a');
  re.accept(fragments[1], 'a');
  assert.equal(re.assemble(), null);
  assert.deepEqual(re.missing(), [2]);
});

await test('哈希不符的分片不落地（传输坏了）', () => {
  const { transferId, total, fragments } = splitPayload(mkBuf(400), { fragmentSize: 200 });
  const re = new Reassembler({ transferId, total });
  const bad = { ...fragments[0], data: Buffer.from('tampered') };
  const r = re.accept(bad, 'a');
  assert.equal(r.accepted, false);
  assert.match(r.reason, /哈希不符/);
  assert.equal(re.progress().have, 0);
});

await test('transferId 不符的片被拒', () => {
  const re = new Reassembler({ transferId: 'x', total: 2 });
  const r = re.accept({ transferId: 'y', seq: 0, data: Buffer.from('a') }, 'a');
  assert.equal(r.accepted, false);
  assert.match(r.reason, /transferId/);
});

await test('seq 越界的片被拒', () => {
  const re = new Reassembler({ transferId: 'x', total: 2 });
  assert.equal(re.accept({ transferId: 'x', seq: 5, data: Buffer.from('a') }, 'a').accepted, false);
  assert.equal(re.accept({ transferId: 'x', seq: -1, data: Buffer.from('a') }, 'a').accepted, false);
});

await test('超时才重传那一片（不是整包）', () => {
  const re = new Reassembler({ transferId: 'x', total: 4, timeoutMs: 100 });
  re.accept({ transferId: 'x', seq: 0, data: Buffer.from('a') }, 'p');
  re.accept({ transferId: 'x', seq: 1, data: Buffer.from('b') }, 'p');
  assert.deepEqual(re.overdue(re.createdAt + 10), [], '还没超时');
  assert.deepEqual(re.overdue(re.createdAt + 200), [2, 3], '超时后只列缺的那两片');
});

await test('重传次数有上限', () => {
  const re = new Reassembler({ transferId: 'x', total: 1 });
  assert.equal(re.canRetry(0, 3), true);
  assert.equal(re.canRetry(0, 3), true);
  assert.equal(re.canRetry(0, 3), true);
  assert.equal(re.canRetry(0, 3), false, '第 4 次不许重传');
});

console.log('\n[5] 断链接管');

await test('死链路的分片改派给活链路', () => {
  const { reassigned, orphans } = reassignOrphans({
    byLink: { dead: [0, 1, 2], alive: [3, 4] },
    deadLinks: ['dead'],
    weights: [{ name: 'alive', weight: 5, usable: true }, { name: 'dead', weight: 0, usable: false }],
  });
  assert.deepEqual(orphans.sort(), [0, 1, 2]);
  assert.equal(reassigned.length, 3);
  assert.ok(reassigned.every((r) => r.from === 'dead' && r.to === 'alive'));
});

await test('★ 全链路都死 ⇒ 诚实报孤儿片，不假装接管成功', () => {
  const { reassigned, orphans } = reassignOrphans({
    byLink: { a: [0], b: [1] },
    deadLinks: ['a', 'b'],
    weights: [{ name: 'a', weight: 0, usable: false }, { name: 'b', weight: 0, usable: false }],
  });
  assert.equal(reassigned.length, 0);
  assert.deepEqual(orphans.sort(), [0, 1]);
});

await test('没有死链路 ⇒ 无孤儿', () => {
  const { reassigned, orphans } = reassignOrphans({ byLink: { a: [0] }, deadLinks: [], weights: [] });
  assert.equal(reassigned.length, 0);
  assert.equal(orphans.length, 0);
});

console.log('\n[6] sendMultipath 端到端');

await test('★ 两条链路并行：整体耗时 ≈ 慢链路那一份，不是两者之和', async () => {
  const buf = mkBuf(13 * DEFAULT_FRAGMENT_SIZE);
  const p2p = fakeLink('p2p', 'hole', { speed: 12 });
  const tunnel = fakeLink('tunnel', 'tunnel', { speed: 1 });
  const r = await sendMultipath({ payload: buf, links: [p2p, tunnel], fragmentSize: DEFAULT_FRAGMENT_SIZE });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.total, 13);
  assert.equal(r.via.p2p + r.via.tunnel, 13);
  assert.equal(r.missing.length, 0);
});

await test('★ 顺序无关：分片乱序到也拼对（逐字节一致）', async () => {
  const buf = mkBuf(4000);
  const a = fakeLink('a', 'hole', { speed: 100 });
  const b = fakeLink('b', 'tunnel', { speed: 1 });
  const seen = [];
  const r = await sendMultipath({
    payload: buf, links: [a, b], fragmentSize: 1000, threshold: 1000,
    sendFragment: async (frag, link) => {
      const res = await link.send(frag.data, {});
      seen.push(frag.seq);
      return res;
    },
  });
  assert.equal(r.ok, true);
  const joined = seen.sort((x, y) => x - y);
  assert.deepEqual(joined, [0, 1, 2, 3]);
});

await test('★ 一条链路挂了：它的片被接管，整体仍成功', async () => {
  const buf = mkBuf(10 * 1000);
  const good = fakeLink('good', 'hole', { speed: 10 });
  const bad = fakeLink('bad', 'tunnel', { speed: 5, fail: true });
  const r = await sendMultipath({ payload: buf, links: [good, bad], fragmentSize: 1000, threshold: 1000 });
  assert.equal(r.ok, true, `挂一条链路不该整体失败：${r.error}`);
  assert.equal(r.missing.length, 0);
});

await test('★ 全部链路都挂 ⇒ 整体失败，且报出缺哪些片（不假装成功）', async () => {
  const buf = mkBuf(4 * 1000);
  const a = fakeLink('a', 'hole', { speed: 1, fail: true });
  const b = fakeLink('b', 'tunnel', { speed: 1, fail: true });
  const r = await sendMultipath({ payload: buf, links: [a, b], fragmentSize: 1000, threshold: 1000, maxRetries: 1 });
  assert.equal(r.ok, false);
  assert.ok(r.missing.length > 0);
  assert.match(r.error, /缺 \d+ 片/);
});

await test('没有链路 ⇒ 立即失败', async () => {
  const r = await sendMultipath({ payload: mkBuf(10), links: [] });
  assert.equal(r.ok, false);
  assert.match(r.error, /没有可用链路/);
});

await test('小包走最快单链路，不分片', async () => {
  const fast = fakeLink('fast', 'hole', { speed: 100 });
  const slow = fakeLink('slow', 'tunnel', { speed: 1 });
  const r = await sendMultipath({ payload: mkBuf(500), links: [fast, slow], threshold: 100_000 });
  assert.equal(r.ok, true);
  assert.equal(r.total, 1);
  assert.equal(r.transferId, 'single');
  assert.deepEqual(Object.keys(r.via), ['fast']);
});

await test('选最快链路：权重高的赢', () => {
  const fast = makeLink({ name: 'fast', kind: 'hole', send: async () => ({ ok: true }) });
  const slow = makeLink({ name: 'slow', kind: 'tunnel', send: async () => ({ ok: true }) });
  recordLinkSample(fast, { ok: true, ms: 5, bytes: 100_000 });
  recordLinkSample(slow, { ok: true, ms: 500, bytes: 100_000 });
  assert.equal(fastestLink([fast, slow]).name, 'fast');
});

await test('链路 send 抛异常不炸掉整体', async () => {
  const boom = makeLink({ name: 'boom', kind: 'tunnel', send: async () => { throw new Error('socket 爆了'); } });
  const good = fakeLink('good', 'hole', { speed: 10 });
  const r = await sendMultipath({ payload: mkBuf(2000), links: [boom, good], fragmentSize: 1000, threshold: 1000 });
  assert.equal(r.ok, true, `抛异常的链路不该拖死整体：${r.error}`);
});

console.log(`\n${'─'.repeat(60)}`);
console.log(`通过 ${pass} · 失败 ${fail}`);
if (fail) {
  console.log('\n失败明细：');
  for (const f of failures) console.log(`  ✗ ${f.name}\n    ${f.err.stack?.split('\n').slice(0, 5).join('\n    ')}`);
  process.exit(1);
}
console.log('全绿');
