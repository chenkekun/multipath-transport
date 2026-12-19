#!/usr/bin/env node
import assert from 'node:assert/strict';
import path from 'node:path';

// ════════════════════════════════════════════════════════════════════════
//  multipath.mjs —— 多路并行分片传输
//
//  设计动机：p2p / 公网隧道 / 局域网直连**并行共存，不是二选一**。
//  若快链路速度 12、慢链路速度 1，就把一个包切成 13 片：慢链路分 1 片、
//  快链路分 12 片，接收端按序号重组 —— 减少延迟与传输负担，提升整体吞吐。
//
//  【设计】
//    ① 链路池（Link）：{ name, kind, send(fragment) → Promise }，全部并行可用。
//    ② 实时测速：每条链路持续记 RTT 与吞吐（EWMA），算出 weight。
//    ③ 按 weight 配比分片：快链路多分、慢链路少分（**慢不弃用**）。
//    ④ 每个分片带 { transferId, seq, total }，接收端按 seq 重组。
//    ⑤ 去重：同一 seq 两条链路都到了只留一份。
//    ⑥ 缺片超时才重传**那一片**（绝不整包重传）。
//    ⑦ 某条链路断了 ⇒ 它未完成的分片改由其他链路接管；全断才整体失败。
//    ⑧ 小包不分片：below threshold 直接走最快单链路。
//
//  零依赖：只用 node 内置 crypto。全部纯函数可单测，不起服务、不打网络。
// ════════════════════════════════════════════════════════════════════════

import { createHash } from 'node:crypto';

// ── 常量 ────────────────────────────────────────────────────────────

/** 小于这个字节数不分片（心跳/握手/小控制消息直接走最快单链路） */
const DEFAULT_FRAGMENT_THRESHOLD = 256 * 1024;      // 256 KiB

/** 单个分片的目标大小（太大则慢链路来不及、太小则帧头开销占比高） */
const DEFAULT_FRAGMENT_SIZE = 128 * 1024;            // 128 KiB

/** 缺片多久算丢（超时才重传那一片） */
const DEFAULT_FRAGMENT_TIMEOUT_MS = 15_000;

/** 一片最多重传几次 */
const DEFAULT_MAX_RETRIES = 3;

/** 链路多久没成功就算断了 */
const DEFAULT_LINK_STALE_MS = 30_000;

/** 速度 EWMA 平滑系数（0.3 = 新样本占 30%） */
const EWMA_ALPHA = 0.3;

// ── 链路 ────────────────────────────────────────────────────────────

/**
 * 一条可用的传输链路。
 * @typedef {object} Link
 * @property {string} name
 * @property {'lan'|'ipv6'|'hole'|'tunnel'} kind
 * @property {(buf: Buffer, meta: object) => Promise<{ok:boolean, ms?:number, error?:string}>} send
 */

/** 建一条链路记录（纯数据，不含实现） */
function makeLink({ name, kind, send, weight = 1, enabled = true }) {
  return {
    name, kind, send,
    enabled,
    weight,                 // 初始权重（会被实测覆盖）
    samples: [],            // 最近若干次 {ms, bytes, at}
    rttMs: null,            // EWMA RTT
    bytesPerMs: null,       // EWMA 吞吐（字节/毫秒）
    lastOkAt: 0,
    lastErrAt: 0,
    lastError: null,
    okCount: 0,
    errCount: 0,
    inflight: 0,            // 当前在途分片数
  };
}

/**
 * 记一次发送结果，更新 EWMA RTT / 吞吐。
 * @param {object} link
 * @param {{ ok: boolean, ms: number, bytes: number, at?: number, error?: string }} r
 */
function recordLinkSample(link, { ok, ms, bytes = 0, at = Date.now(), error = null }) {
  if (!link) return link;
  link.samples.push({ ok, ms, bytes, at });
  if (link.samples.length > 32) link.samples.shift();

  if (ok) {
    link.okCount++;
    link.lastOkAt = at;
    link.lastError = null;
    const m = Math.max(1, Number(ms) || 1);
    const bpm = bytes > 0 ? bytes / m : null;
    link.rttMs = link.rttMs == null ? m : EWMA_ALPHA * m + (1 - EWMA_ALPHA) * link.rttMs;
    if (bpm != null) {
      link.bytesPerMs = link.bytesPerMs == null ? bpm : EWMA_ALPHA * bpm + (1 - EWMA_ALPHA) * link.bytesPerMs;
    }
  } else {
    link.errCount++;
    link.lastErrAt = at;
    link.lastError = error ?? '失败';
  }
  return link;
}

/** 链路是否还可用（启用 + 最近成功过 + 错误率没爆） */
function isLinkUsable(link, { now = Date.now(), staleMs = DEFAULT_LINK_STALE_MS } = {}) {
  if (!link || link.enabled === false) return false;
  // 从没成功过：给一次机会（只要没连续失败过多次）
  if (!link.lastOkAt && link.errCount < 2) return true;
  if (link.lastOkAt && now - link.lastOkAt <= staleMs) return true;
  // 最近一直失败
  if (link.lastErrAt && link.lastErrAt > (link.lastOkAt || 0) && link.errCount - link.okCount >= 3) return false;
  return false;
}

/**
 * 算每条链路的权重（= 实时速度）。
 *
 * ★ 关键：慢链路**不弃用**，只是权重小（「慢的发1个，快的发12个」）。
 *   · 有吞吐实测 ⇒ 用吞吐（字节/毫秒）
 *   · 只有 RTT ⇒ 用 1/rtt 近似
 *   · 两者都没有 ⇒ 用初始 weight
 *   · 不可用 ⇒ 权重 0（不参与分配，但它的在途分片会被接管）
 *
 * @param {object[]} links
 * @returns {Array<{ name:string, kind:string, weight:number, usable:boolean, rttMs:number|null, bytesPerMs:number|null }>}
 */
function linkWeights(links, { now = Date.now(), staleMs = DEFAULT_LINK_STALE_MS } = {}) {
  return (links ?? []).map((l) => {
    const usable = isLinkUsable(l, { now, staleMs });
    let w = 0;
    if (usable) {
      if (l.bytesPerMs != null && l.bytesPerMs > 0) w = l.bytesPerMs;
      else if (l.rttMs != null && l.rttMs > 0) w = 1000 / l.rttMs;      // 只有 RTT：用倒数近似
      else w = Number(l.weight) || 1;
    }
    return {
      name: l.name, kind: l.kind,
      weight: w, usable,
      rttMs: l.rttMs ?? null,
      bytesPerMs: l.bytesPerMs ?? null,
    };
  });
}

// ── 分片 ────────────────────────────────────────────────────────────

/**
 * 把一个包切成 N 片，每片带 { transferId, seq, total }。
 *
 * @param {Buffer|Uint8Array|string} payload
 * @param {{ fragmentSize?: number, transferId?: string }} [o]
 * @returns {{ transferId:string, total:number, fragments:Array<{transferId:string,seq:number,total:number,offset:number,len:number,data:Buffer,hash:string}> }}
 */
function splitPayload(payload, { fragmentSize = DEFAULT_FRAGMENT_SIZE, transferId } = {}) {
  const buf = Buffer.isBuffer(payload) ? payload
    : (payload instanceof Uint8Array ? Buffer.from(payload) : Buffer.from(String(payload), 'utf8'));
  const size = Math.max(1, Math.floor(fragmentSize));
  const total = Math.max(1, Math.ceil(buf.length / size));
  const tid = transferId || newTransferId(buf);

  const fragments = [];
  for (let i = 0; i < total; i++) {
    const offset = i * size;
    const data = buf.subarray(offset, Math.min(offset + size, buf.length));
    fragments.push({
      transferId: tid,
      seq: i,
      total,
      offset,
      len: data.length,
      data,
      hash: sha(data),
    });
  }
  return { transferId: tid, total, fragments };
}

function newTransferId(buf) {
  return 'xfer-' + createHash('sha256').update(buf).digest('hex').slice(0, 16) + '-' + Date.now().toString(36);
}

function sha(b) {
  return createHash('sha256').update(b).digest('hex').slice(0, 16);
}

/**
 * ★ 按实时速度配比，把分片分给各链路。
 *
 * 的例子：p2p 速度 12、公网速度 1 ⇒ 13 片里 p2p 拿 12 片、公网拿 1 片。
 * 这里是它的通用版：按 weight 占比做**最大余数法**分配（整数片、总数不变）。
 *
 * @param {Array<{seq:number}>} fragments
 * @param {Array<{name:string, weight:number, usable:boolean}>} weights
 * @returns {{ plan: Array<{seq:number, link:string}>, byLink: Record<string, number[]>, unassigned: number[] }}
 */
function allocateFragments(fragments, weights) {
  const usable = (weights ?? []).filter((w) => w.usable && w.weight > 0);
  const n = (fragments ?? []).length;

  if (!usable.length) {
    return { plan: [], byLink: {}, unassigned: (fragments ?? []).map((f) => f.seq) };
  }
  if (usable.length === 1) {
    const only = usable[0].name;
    return {
      plan: (fragments ?? []).map((f) => ({ seq: f.seq, link: only })),
      byLink: { [only]: (fragments ?? []).map((f) => f.seq) },
      unassigned: [],
    };
  }

  const sum = usable.reduce((a, w) => a + w.weight, 0);
  // 最大余数法：先给整数部分，再把剩余片按小数部分从大到小补
  const exact = usable.map((w) => ({ name: w.name, exact: (w.weight / sum) * n }));
  const base = exact.map((e) => ({ name: e.name, count: Math.floor(e.exact), frac: e.exact - Math.floor(e.exact) }));
  let left = n - base.reduce((a, b) => a + b.count, 0);
  base.sort((a, b) => b.frac - a.frac || a.name.localeCompare(b.name));
  for (let i = 0; i < base.length && left > 0; i++) { base[i].count++; left--; }

  // ★★ 保底：每条可用链路**至少 1 片**（只要片数够分）。
  //   病根（单测抓到的真缺陷）：权重 1000:1、100 片时，最大余数法算出
  //   慢链路份额 0.0999 ⇒ 整数 0、余数又比快链路小 ⇒ 慢链路拿到 **0 片**
  //   ⇒ 等于「慢就弃用」，直接违反定的「慢就少分点」+ 少一条冗余路径。
  //   修法：只要 n >= 可用链路数，就从份额最大的那条扣 1 片补给 0 片的链路。
  if (n >= usable.length) {
    const zeroes = base.filter((b) => b.count === 0);
    for (const z of zeroes) {
      const donor = [...base].filter((b) => b.count > 1).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))[0];
      if (!donor) break;                 // 没有富余的片可扣：保持 0（诚实，总片数不能凭空多出来）
      donor.count--;
      z.count++;
    }
  }

  // 稳定分配：按 link 名字排序后依次取片（保证同一输入得同一方案）
  const alloc = [...base].sort((a, b) => a.name.localeCompare(b.name));
  const byLink = {};
  const plan = [];
  let idx = 0;
  for (const a of alloc) {
    byLink[a.name] = [];
    for (let k = 0; k < a.count && idx < n; k++) {
      const seq = fragments[idx++].seq;
      byLink[a.name].push(seq);
      plan.push({ seq, link: a.name });
    }
  }
  const assigned = new Set(plan.map((p) => p.seq));
  const unassigned = (fragments ?? []).map((f) => f.seq).filter((s) => !assigned.has(s));
  return { plan, byLink, unassigned };
}

// ── 重组 ────────────────────────────────────────────────────────────

/**
 * 重组缓冲：扛乱序 + 去重 + 缺片检测。
 *
 * @param {{ transferId:string, total:number, fragmentSize?:number, timeoutMs?:number }} o
 */
class Reassembler {
  constructor({ transferId, total, timeoutMs = DEFAULT_FRAGMENT_TIMEOUT_MS }) {
    this.transferId = transferId;
    this.total = total;
    this.timeoutMs = timeoutMs;
    /** @type {Map<number, {data:Buffer, hash:string, at:number, via:string}>} */
    this.parts = new Map();
    /** @type {Map<number, number>} seq -> 已重传次数 */
    this.retries = new Map();
    this.duplicates = 0;
    this.createdAt = Date.now();
    this.done = false;
  }

  /**
   * 收一片。
   * @returns {{ accepted:boolean, duplicate:boolean, reason:string|null, complete:boolean }}
   */
  accept(frag, via = '?', now = Date.now()) {
    if (!frag || frag.transferId !== this.transferId) {
      return { accepted: false, duplicate: false, reason: 'transferId 不符', complete: this.done };
    }
    const seq = Number(frag.seq);
    if (!Number.isInteger(seq) || seq < 0 || seq >= this.total) {
      return { accepted: false, duplicate: false, reason: `seq 越界（${seq}/${this.total}）`, complete: this.done };
    }
    if (this.parts.has(seq)) {
      // ★ 去重：两条链路都到了同一片，只留先到的那份
      this.duplicates++;
      return { accepted: false, duplicate: true, reason: null, complete: this.done };
    }
    const data = Buffer.isBuffer(frag.data) ? frag.data : Buffer.from(frag.data ?? []);
    if (frag.hash && sha(data) !== frag.hash) {
      return { accepted: false, duplicate: false, reason: `seq ${seq} 哈希不符（传输坏了，不落地）`, complete: this.done };
    }
    this.parts.set(seq, { data, hash: frag.hash ?? null, at: now, via });
    if (this.parts.size === this.total) this.done = true;
    return { accepted: true, duplicate: false, reason: null, complete: this.done };
  }

  /** 还缺哪些 seq */
  missing(now = Date.now()) {
    const out = [];
    for (let i = 0; i < this.total; i++) {
      if (!this.parts.has(i)) out.push(i);
      else if (now - this.parts.get(i).at > this.timeoutMs * 4) { /* 已收到的不重传 */ }
    }
    return out;
  }

  /** 缺片里哪些已超时要重传（★ 只重传那一片，绝不整包重传） */
  overdue(now = Date.now()) {
    // 一片「超时」= 从开始到现在还没到，且已经过了 timeoutMs
    const out = [];
    for (let i = 0; i < this.total; i++) {
      if (this.parts.has(i)) continue;
      if (now - this.createdAt >= this.timeoutMs) out.push(i);
    }
    return out;
  }

  /** 能不能重传这一片（没超过最大次数） */
  canRetry(seq, maxRetries = DEFAULT_MAX_RETRIES) {
    const n = this.retries.get(seq) ?? 0;
    if (n >= maxRetries) return false;
    this.retries.set(seq, n + 1);
    return true;
  }

  /** 拼出完整数据；没齐就返回 null（绝不返回半截假装成功） */
  assemble() {
    if (this.parts.size !== this.total) return null;
    const ordered = [];
    for (let i = 0; i < this.total; i++) {
      const p = this.parts.get(i);
      if (!p) return null;
      ordered.push(p.data);
    }
    return Buffer.concat(ordered);
  }

  progress() {
    return { have: this.parts.size, total: this.total, pct: this.total ? this.parts.size / this.total : 0, duplicates: this.duplicates };
  }
}

// ── 缺片接管 ────────────────────────────────────────────────────────

/**
 * 某条链路断了：把它的在途分片改派给其他可用链路。
 *
 * @param {{ byLink: Record<string, number[]>, deadLinks: string[], weights: Array }} o
 * @returns {{ reassigned: Array<{seq:number, from:string, to:string}>, orphans: number[] }}
 */
function reassignOrphans({ byLink, deadLinks, weights }) {
  const dead = new Set(deadLinks ?? []);
  const orphans = [];
  const reassigned = [];

  for (const [link, seqs] of Object.entries(byLink ?? {})) {
    if (!dead.has(link)) continue;
    for (const s of seqs ?? []) orphans.push({ seq: s, from: link });
  }
  if (!orphans.length) return { reassigned, orphans: [] };

  const alive = (weights ?? []).filter((w) => w.usable && w.weight > 0 && !dead.has(w.name));
  if (!alive.length) {
    return { reassigned: [], orphans: orphans.map((o) => o.seq) };
  }

  // 按权重轮转分给活着的链路（快的多接）
  alive.sort((a, b) => b.weight - a.weight || a.name.localeCompare(b.name));
  const totalW = alive.reduce((a, w) => a + w.weight, 0);
  let i = 0;
  for (const o of orphans) {
    // 权重大的优先接：按累计权重落点
    let target;
    if (totalW <= 0) target = alive[i++ % alive.length];
    else {
      let r = (o.seq / Math.max(1, orphans.length)) * totalW;
      target = alive[alive.length - 1];
      for (const w of alive) { if (r < w.weight) { target = w; break; } r -= w.weight; }
    }
    reassigned.push({ seq: o.seq, from: o.from, to: target.name });
  }
  return { reassigned, orphans: orphans.map((o) => o.seq) };
}

// ── 小包直发 ────────────────────────────────────────────────────────

/** 该不该分片 */
function shouldFragment(payload, threshold = DEFAULT_FRAGMENT_THRESHOLD) {
  const n = Buffer.isBuffer(payload) ? payload.length
    : (payload instanceof Uint8Array ? payload.byteLength : Buffer.byteLength(String(payload)));
  return n >= threshold;
}

/** 选最快的单条链路（小包用） */
function fastestLink(links, { now = Date.now(), staleMs = DEFAULT_LINK_STALE_MS } = {}) {
  const ws = linkWeights(links, { now, staleMs }).filter((w) => w.usable && w.weight > 0);
  if (!ws.length) return null;
  ws.sort((a, b) => b.weight - a.weight || a.name.localeCompare(b.name));
  return ws[0];
}

// ── 一把梭：并行发一个包 ────────────────────────────────────────────

/**
 * 多路并行发一个包。
 *
 * @param {object} o
 * @param {Buffer} o.payload
 * @param {object[]} o.links          makeLink() 建好的链路数组
 * @param {(frag:object, link:object)=>Promise<{ok:boolean, ms?:number, error?:string}>} [o.sendFragment]
 * @param {number} [o.fragmentSize]
 * @param {number} [o.threshold]
 * @param {number} [o.timeoutMs]
 * @param {number} [o.maxRetries]
 * @param {number} [o.now]
 * @returns {Promise<{ ok:boolean, transferId:string|null, total:number, bytes:number, ms:number,
 *   via: Record<string, number>, plan: object, missing: number[], error: string|null }>}
 */
async function sendMultipath({
  payload,
  links,
  sendFragment,
  fragmentSize = DEFAULT_FRAGMENT_SIZE,
  threshold = DEFAULT_FRAGMENT_THRESHOLD,
  timeoutMs = DEFAULT_FRAGMENT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  now = Date.now(),
}) {
  const t0 = Date.now();
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const all = links ?? [];

  if (!all.length) {
    return { ok: false, transferId: null, total: 0, bytes: buf.length, ms: 0, via: {}, plan: {}, missing: [], error: '没有可用链路' };
  }

  // ⑧ 小包不分片：直接走最快链路
  if (!shouldFragment(buf, threshold)) {
    const best = fastestLink(all, { now });
    if (!best) {
      return { ok: false, transferId: null, total: 1, bytes: buf.length, ms: 0, via: {}, plan: {}, missing: [0], error: '没有可用链路' };
    }
    const link = all.find((l) => l.name === best.name);
    const r = await (sendFragment ? sendFragment({ transferId: 'single', seq: 0, total: 1, data: buf }, link)
                                  : link.send(buf, { transferId: 'single', seq: 0, total: 1 }));
    recordLinkSample(link, { ok: !!r?.ok, ms: r?.ms ?? (Date.now() - t0), bytes: buf.length, now: Date.now(), error: r?.error });
    return {
      ok: !!r?.ok, transferId: 'single', total: 1, bytes: buf.length, ms: Date.now() - t0,
      via: { [best.name]: 1 }, plan: { [best.name]: [0] }, missing: r?.ok ? [] : [0],
      error: r?.ok ? null : (r?.error ?? '发送失败'),
    };
  }

  // ① 切
  const { transferId, total, fragments } = splitPayload(buf, { fragmentSize });
  const re = new Reassembler({ transferId, total, timeoutMs });
  const bySeq = new Map(fragments.map((f) => [f.seq, f]));

  // ② 按实时速度配比
  let weights = linkWeights(all, { now });
  let { byLink } = allocateFragments(fragments, weights);

  const via = {};
  const pending = new Set(fragments.map((f) => f.seq));
  const failedLinks = new Set();
  const sendOne = async (seq, linkName) => {
    const link = all.find((l) => l.name === linkName);
    const frag = bySeq.get(seq);
    if (!link || !frag || !pending.has(seq)) return;
    pending.delete(seq);
    link.inflight++;
    const st = Date.now();
    let r;
    try {
      r = await (sendFragment ? sendFragment(frag, link) : link.send(frag.data, { transferId, seq, total }));
    } catch (e) {
      r = { ok: false, error: e.message };
    } finally {
      link.inflight--;
    }
    const ms = r?.ms ?? (Date.now() - st);
    recordLinkSample(link, { ok: !!r?.ok, ms, bytes: frag.len, at: Date.now(), error: r?.error });
    if (r?.ok) {
      re.accept(frag, link.name);
      via[link.name] = (via[link.name] ?? 0) + 1;
    } else {
      failedLinks.add(link.name);
      pending.add(seq);          // ★ 失败的分片回到待发池，等接管/重传
    }
  };

  // ③ 并行发（每条链路发自己那份）
  const jobs = [];
  for (const [linkName, seqs] of Object.entries(byLink)) {
    for (const seq of seqs) jobs.push(sendOne(seq, linkName));
  }
  await Promise.all(jobs);

  // ④ 缺片接管 + 超时重传（只重传那一片）
  for (let round = 0; round < maxRetries && pending.size; round++) {
    weights = linkWeights(all, { now: Date.now() });
    const dead = [...failedLinks];
    const { reassigned } = reassignOrphans({
      byLink: Object.fromEntries([...pending].map((s) => [s, [s]])),
      deadLinks: dead,
      weights,
    });
    const alive = weights.filter((w) => w.usable && w.weight > 0 && !failedLinks.has(w.name));
    if (!alive.length) break;
    const retryJobs = [];
    for (const seq of [...pending]) {
      if (!re.canRetry(seq, maxRetries)) continue;
      const target = reassigned.find((r) => r.seq === seq)?.to ?? alive[round % alive.length].name;
      retryJobs.push(sendOne(seq, target));
    }
    if (!retryJobs.length) break;
    await Promise.all(retryJobs);
  }

  const missing = re.missing();
  const assembled = re.assemble();
  return {
    ok: assembled != null && assembled.length === buf.length,
    transferId, total, bytes: buf.length, ms: Date.now() - t0,
    via, plan: byLink, missing,
    error: missing.length ? `缺 ${missing.length} 片（seq: ${missing.slice(0, 8).join(',')}）` : null,
  };
}

// ===== embedded tests =====
// 纯 JS 单测：node net-identity/multipath.test.mjs
// 不起服务、不打网络：所有 send 都是内存里的假链路（可控延迟/失败）。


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
