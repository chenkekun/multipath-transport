#!/usr/bin/env node
import assert from 'node:assert/strict';

// ════════════════════════════════════════════════════════════════════════
//  fingerprint.mjs —— 稳定设备指纹
//
//  【为什么需要】
//    用 `node_id` 当设备身份时，`node_id` 由启动参数决定（`--id linux-main`）
//    或默认 `node-${os.hostname()}`。它跟硬件**没有**任何绑定关系 ⇒ 同一台设备
//    可以顶着多个 id 出现，删了一个 id 另一个 id 照样在。
//
//  【设计】
//    指纹 = 硬件锚点的稳定哈希，锚点按可靠度分层（tier）：
//      A1 全局管理（厂商烧录）物理网卡 MAC 集合   ← 首选
//      A2 本地管理（随机化）物理网卡 MAC 集合      ← Android 随机 MAC / 隐私 MAC
//      B  machine-id / product_uuid                ← MAC 完全拿不到时
//      C  hostname + platform + arch               ← 最后兜底
//    **一旦算出并落盘，就永远以盘上那份为准**（除非显式 reset）——
//    这是「重启不变」「插拔网卡不变」「换网段不变」的唯一保证。
//
//  【为什么不用单 MAC】
//    多网卡（有线+无线+蓝牙）时单 MAC 会随「当前用哪块」漂移；用**集合**并排序，
//    插拔一块网卡虽然会改变集合，但因落盘锁定，线上指纹不会跟着变。
//
//  零依赖：只用 node 内置 crypto / fs / os / path。
//  全部函数可注入输入（ifaces / machineId / …），便于纯 JS 单测，不起服务。
// ════════════════════════════════════════════════════════════════════════

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const FP_VERSION = 'nfp1';

/** 指纹文件里除 fp 之外要留的溯源字段 */
const FP_STORE_VERSION = 1;

// ── 虚拟 / 容器 / 隧道网卡：名字特征 ────────────────────────────────
//   这些网卡的 MAC 由软件生成，**不代表这台物理设备**，必须排除，
//   否则 Docker 起一个容器就多一台「设备」。
const VIRTUAL_NAME_RE = new RegExp([
  '^lo$',                       // 回环
  '^docker\\d*$',               // Docker 默认网桥 docker0
  '^br-',                       // Docker 自定义网桥 br-xxxx
  '^docker_gwbridge$',
  '^veth',                      // Docker/K8s veth pair（每容器一对，MAC 每次不同）
  '^virbr\\d*$',                // libvirt
  '^vmnet\\d*$',                // VMware
  '^vboxnet\\d*$',              // VirtualBox
  '^tun\\d*$', '^tap\\d*$',     // OpenVPN / 虚拟网卡
  '^wg\\d*$',                   // WireGuard
  '^zt',                        // ZeroTier
  '^awdl\\d*$', '^llw\\d*$',    // Apple 隔空投送
  '^anpi\\d*$', '^ap\\d+$',     // Apple 内部
  '^utun\\d*$',                 // macOS 隧道
  '^ham\\d*$', '^pan\\d+$',     // 蓝牙网络
  '^en\\d+veth',
].join('|'), 'i');

/** 常见虚拟化厂商 OUI（前 3 字节）：即使网卡名不暴露，也要按 OUI 排掉 */
const VIRTUAL_OUI = new Set([
  '02:42:00',   // Docker 容器
  '52:54:00',   // QEMU / KVM 默认
  '08:00:27',   // VirtualBox
  '00:0c:29',   // VMware
  '00:50:56',   // VMware
  '00:15:5d',   // Hyper-V
  '00:16:3e',   // Xen
  '00:1a:4b',   // Parallels
  '00:03:ff',   // Microsoft 虚拟
  '02:00:00',   // 手工/容器
  '00:ff:ff',
]);

// ── MAC 基础判定 ────────────────────────────────────────────────────

/** 规范化成小写冒号分隔；非法返回 null */
function normalizeMac(m) {
  if (m == null) return null;
  const hex = String(m).trim().toLowerCase().replace(/[^0-9a-f]/g, '');
  if (hex.length !== 12) return null;
  const parts = [];
  for (let i = 0; i < 12; i += 2) parts.push(hex.slice(i, i + 2));
  return parts.join(':');
}

const ZERO_MAC = '00:00:00:00:00:00';
const BCAST_MAC = 'ff:ff:ff:ff:ff:ff';

/**
 * 是不是一个「能当硬件锚点」的 MAC。
 * 排掉：格式非法 / 全零 / 广播 / 组播（首字节最低位 = 1）。
 */
function isUsableMac(m) {
  const n = normalizeMac(m);
  if (!n) return false;
  if (n === ZERO_MAC || n === BCAST_MAC) return false;
  const first = parseInt(n.slice(0, 2), 16);
  if (first & 0x01) return false;          // 组播 / 广播位
  return true;
}

/**
 * 本地管理地址（locally administered）：首字节第二低位 = 1。
 * Android 10+ / iOS / Windows「随机硬件地址」都落这一类 —— 会随 SSID 变化，
 * 所以**不能当首选锚点**，只能当 A2 弱锚点。
 */
function isLocallyAdministered(m) {
  const n = normalizeMac(m);
  if (!n) return false;
  const first = parseInt(n.slice(0, 2), 16);
  return !!(first & 0x02);
}

function isVirtualOui(m) {
  const n = normalizeMac(m);
  return !!n && VIRTUAL_OUI.has(n.slice(0, 8));
}

/** 网卡名看着像虚拟网卡 */
function isVirtualName(name) {
  return VIRTUAL_NAME_RE.test(String(name ?? '').trim());
}

// ── 网卡分类 ────────────────────────────────────────────────────────

/**
 * 把 os.networkInterfaces() 的输出（或等价结构）分成强弱两档物理 MAC。
 *
 * @param {Record<string, Array<{mac?:string, internal?:boolean, family?:string|number}>>} ifaces
 * @returns {{ strong: string[], weak: string[], dropped: Array<{name:string, mac:string|null, why:string}> }}
 */
function classifyInterfaces(ifaces = {}) {
  const strong = new Set();
  const weak = new Set();
  const dropped = [];

  for (const [name, addrs] of Object.entries(ifaces ?? {})) {
    const list = Array.isArray(addrs) ? addrs : [];
    if (!list.length) continue;
    const virtName = isVirtualName(name);
    for (const a of list) {
      const raw = a?.mac ?? null;
      const mac = normalizeMac(raw);
      if (virtName) {
        dropped.push({ name, mac, why: 'virtual-name' });
        continue;
      }
      if (!isUsableMac(mac)) {
        dropped.push({ name, mac, why: 'unusable-mac' });
        continue;
      }
      if (isVirtualOui(mac)) {
        dropped.push({ name, mac, why: 'virtual-oui' });
        continue;
      }
      if (isLocallyAdministered(mac)) weak.add(mac);
      else strong.add(mac);
    }
  }

  return {
    strong: [...strong].sort(),
    weak: [...weak].sort(),
    dropped,
  };
}

/** 排序去重后拼成稳定 key（顺序无关 ⇒ 多网卡枚举顺序变化不影响结果） */
function stableMacKey(macs) {
  return [...new Set((macs ?? []).map(normalizeMac).filter(Boolean))].sort().join(',');
}

function digest(s) {
  return createHash('sha256').update(String(s)).digest('hex').slice(0, 16);
}

/**
 * 由 MAC 集合算指纹。空集合返回 null（调用方负责降级）。
 * @param {string[]} macs
 * @param {string} tier 'A1' | 'A2'
 */
function fingerprintFromMacs(macs, tier = 'A1') {
  const key = stableMacKey(macs);
  if (!key) return null;
  return `${FP_VERSION}-${tier}-${digest(`${tier}|${key}`)}`;
}

/**
 * 降级指纹（B/C 层）。
 * @param {{machineId?:string|null, hostname?:string, platform?:string, arch?:string}} o
 */
function fingerprintFromFallback({ machineId = null, hostname = '', platform = '', arch = '' } = {}) {
  const mid = String(machineId ?? '').trim().toLowerCase();
  if (mid) return `${FP_VERSION}-B-${digest(`B|${mid}`)}`;
  const h = String(hostname ?? '').trim().toLowerCase();
  if (!h) return null;
  return `${FP_VERSION}-C-${digest(`C|${h}|${platform}|${arch}`)}`;
}

// ── 落盘锁定（重启不变 / 插拔网卡不变 / 换网段不变）─────────────────

const DEFAULT_STORE_NAME = 'device-fingerprint.json';

/**
 * 读或建指纹。**盘上有就用盘上的**——这是稳定性的关键。
 *
 * @param {object} o
 * @param {string} o.storePath               指纹文件路径（<dataDir>/device-fingerprint.json）
 * @param {object} [o.ifaces]                os.networkInterfaces() 的结果；缺省取真实值
 * @param {string|null} [o.machineId]        /etc/machine-id 等；缺省自动探测
 * @param {string} [o.hostname]
 * @param {string} [o.platform]
 * @param {string} [o.arch]
 * @param {boolean} [o.reset]                true = 丢弃盘上旧指纹重算（换主板/重装时用）
 * @param {number} [o.now]
 * @returns {{ fp: string|null, tier: string, macs: string[], source: 'store'|'computed', stored: object|null, dropped: Array }}
 */
function loadOrCreateFingerprint({
  storePath,
  ifaces,
  machineId,
  hostname = os.hostname(),
  platform = process.platform,
  arch = process.arch,
  reset = false,
  now = Date.now(),
} = {}) {
  const realIfaces = ifaces ?? os.networkInterfaces();
  const cls = classifyInterfaces(realIfaces);

  if (!reset && storePath) {
    const stored = readStore(storePath);
    if (stored?.fp) {
      return {
        fp: stored.fp,
        tier: stored.tier ?? 'stored',
        macs: Array.isArray(stored.macs) ? stored.macs : [],
        source: 'store',
        stored,
        dropped: cls.dropped,
      };
    }
  }

  // 没落盘（或显式重置）→ 现算，tier 从强到弱
  let fp = null;
  let tier = 'none';
  let macs = [];
  if (cls.strong.length) {
    fp = fingerprintFromMacs(cls.strong, 'A1');
    tier = 'A1';
    macs = cls.strong;
  } else if (cls.weak.length) {
    fp = fingerprintFromMacs(cls.weak, 'A2');
    tier = 'A2';
    macs = cls.weak;
  } else {
    const mid = machineId !== undefined ? machineId : probeMachineId();
    const fb = fingerprintFromFallback({ machineId: mid, hostname, platform, arch });
    if (fb) {
      fp = fb;
      tier = fb.includes('-B-') ? 'B' : 'C';
    }
  }

  const rec = {
    v: FP_STORE_VERSION,
    fp,
    tier,
    macs,
    hostname,
    platform,
    arch,
    created_at: now,
    note: '指纹一旦落盘不再重算（reset=true 才重算）。macs 仅供人工核对，不参与比对。',
  };

  if (storePath && fp) {
    try {
      fs.mkdirSync(path.dirname(storePath), { recursive: true });
      fs.writeFileSync(storePath, JSON.stringify(rec, null, 1));
    } catch { /* 落盘失败不致命：本次仍返回算出的指纹 */ }
  }

  return { fp, tier, macs, source: 'computed', stored: null, dropped: cls.dropped };
}

function readStore(storePath) {
  try {
    const j = JSON.parse(fs.readFileSync(storePath, 'utf8'));
    return (j && typeof j === 'object' && typeof j.fp === 'string') ? j : null;
  } catch { return null; }
}

/** 读 machine-id（Linux: /etc/machine-id；Windows 走注册表由调用方注入，此处不强求） */
function probeMachineId() {
  for (const p of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
    try {
      const s = fs.readFileSync(p, 'utf8').trim();
      if (s.length >= 8) return s;
    } catch { /* 试下一个 */ }
  }
  return null;
}

// ── 去重 / 合并 ─────────────────────────────────────────────────────

/**
 * 按指纹合并设备记录：同一指纹只留一条。
 *
 * 合并规则（全部是「事实合并」，不做主观取舍）：
 *   · lastSeen 取最大（最新的那条赢）
 *   · addr / wanUrl 取**最新那条**的（旧网段地址自然被淘汰）
 *   · addrs / ids 全部保留成数组，便于界面显示「这台设备曾用这些 id / 这些地址」
 *
 * @param {Array<object>} nodes 每项至少 {id, fingerprint?, addr?, wanUrl?, lastSeen?}
 * @param {{ now?: number, ttlMs?: number, idOf?: (n:object)=>string }} [o]
 * @returns {{ merged: Array<object>, duplicates: Array<{fingerprint:string, ids:string[], kept:string, dropped:string[]}> }}
 */
function dedupeByFingerprint(nodes, { now = Date.now(), ttlMs = 90_000, idOf = (n) => String(n?.id ?? '') } = {}) {
  const groups = new Map();
  const noFp = [];

  for (const n of nodes ?? []) {
    const fp = String(n?.fingerprint ?? '').trim();
    if (!fp) { noFp.push(n); continue; }
    if (!groups.has(fp)) groups.set(fp, []);
    groups.get(fp).push(n);
  }

  const merged = [];
  const duplicates = [];

  for (const [fp, arr] of groups) {
    if (arr.length === 1) { merged.push(arr[0]); continue; }
    const sorted = [...arr].sort((a, b) => (Number(b?.lastSeen) || 0) - (Number(a?.lastSeen) || 0));
    const win = sorted[0];
    const ids = sorted.map(idOf);
    merged.push({
      ...win,
      fingerprint: fp,
      aliases: [...new Set(ids)],
      addrs: [...new Set(sorted.map((n) => n?.addr).filter(Boolean))],
      wanUrls: [...new Set(sorted.map((n) => n?.wanUrl).filter(Boolean))],
      online: isFresh(win, { now, ttlMs }),
    });
    duplicates.push({ fingerprint: fp, ids, kept: idOf(win), dropped: ids.slice(1) });
  }

  // 没指纹的**不合并**（宁可各自保留，也不能瞎合并把两台真设备并成一台）
  merged.push(...noFp);

  return { merged, duplicates };
}

/** 心跳是否新鲜（默认 90 秒 TTL） */
function isFresh(n, { now = Date.now(), ttlMs = 90_000 } = {}) {
  const seen = Number(n?.lastSeen) || 0;
  if (!seen) return false;
  if (n?.online === false) return false;
  return (now - seen) < ttlMs;
}

// ── 僵尸清理 ────────────────────────────────────────────────────────

/**
 * 判定一条记录该不该被清出设备列表。
 *
 * 两个独立条件（任一命中即清）—— ★ **不靠黑名单**：
 *   ① 心跳超时超过 evictAfterMs（默认 24h）—— 僵尸
 *   ② 它的局域网地址属于**本机当前网段之外**，且**没有**可用 wanUrl
 *      —— 换网段后旧网段地址永远连不上，留着只会骗人
 *
 * ★ 2026-12-05 「不是不要黑名单这个垃圾东西吗」
 *   ⇒ 原来的第 ③ 条「在遗忘名单里（forgotten）」**已删除** —— 那就是黑名单。
 *   「删了不复活」改由 ① ② 两条客观判据 + 指纹去重保证。
 *
 * @param {object} n
 * @param {object} o
 * @param {number} [o.now]
 * @param {number} [o.ttlMs]           心跳 TTL（默认 90s）
 * @param {number} [o.evictAfterMs]    超时多久才真清（默认 24h）
 * @param {string[]} [o.selfAddrs]     本机当前所有地址
 * @returns {{ evict: boolean, why: string|null }}
 */
function shouldEvict(n, {
  now = Date.now(),
  ttlMs = 90_000,
  evictAfterMs = 24 * 3600_000,
  selfAddrs = [],
} = {}) {
  const seen = Number(n?.lastSeen) || 0;
  const age = now - seen;
  if (!seen || age > evictAfterMs) return { evict: true, why: 'stale' };

  // 换网段：有局域网地址、地址不在本机当前网段、且没有公网地址 ⇒ 永远连不上
  const addr = String(n?.addr ?? '').trim();
  const wan = String(n?.wanUrl ?? '').trim();
  if (addr && !wan && selfAddrs.length && !inAnySubnet24(addr, selfAddrs)) {
    return { evict: true, why: 'foreign-subnet-no-wan' };
  }

  return { evict: false, why: null };
}

/** IPv4 /24 同网段判定 */
function sameSubnet24(a, b) {
  const pa = ipv4Parts(a);
  const pb = ipv4Parts(b);
  if (!pa || !pb) return false;
  return pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2];
}

function inAnySubnet24(addr, addrs) {
  const p = ipv4Parts(addr);
  if (!p) return false;                       // IPv6 / 非法：不在 IPv4 网段比对范围内
  return (addrs ?? []).some((x) => sameSubnet24(addr, x));
}

function ipv4Parts(s) {
  const m = String(s ?? '').trim().replace(/^::ffff:/i, '').match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const nums = m.slice(1).map(Number);
  if (nums.some((x) => x > 255)) return null;
  return nums;
}

/**
 * 一把梭：去重 + 清理。接入主程序时直接调这个。
 * @returns {{ kept: Array<object>, evicted: Array<{id:string, why:string}>, duplicates: Array }}
 */
function reconcileDevices(nodes, opts = {}) {
  const { merged, duplicates } = dedupeByFingerprint(nodes, opts);
  const kept = [];
  const evicted = [];
  for (const n of merged) {
    const r = shouldEvict(n, opts);
    if (r.evict) evicted.push({ id: String(n?.id ?? ''), why: r.why });
    else kept.push(n);
  }
  return { kept, evicted, duplicates };
}

// ===== embedded tests =====
// 纯 JS 单测：node net-identity/fingerprint.test.mjs
// 不起服务、不碰 ~/.config、不改任何现有文件。


let pass = 0;
let fail = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    pass++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    fail++;
    failures.push({ name, err: e });
    console.log(`  ✗ ${name}\n      ${e.message}`);
  }
}

function tmpStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nfp-'));
  return { dir, file: path.join(dir, 'device-fingerprint.json') };
}

const iface = (mac, family = 'IPv4', internal = false) => ({ mac, family, internal });

console.log('\n[1] MAC 基础判定');

test('normalizeMac 统一各种写法', () => {
  assert.equal(normalizeMac('8C-E9-EE-EB-79-A4'), '8c:e9:ee:eb:79:a4');
  assert.equal(normalizeMac('8c:e9:ee:eb:79:a4'), '8c:e9:ee:eb:79:a4');
  assert.equal(normalizeMac(' 8CE9EEEB79A4 '), '8c:e9:ee:eb:79:a4');
  assert.equal(normalizeMac('bogus'), null);
  assert.equal(normalizeMac(null), null);
});

test('全零 / 广播 / 组播 MAC 不可用', () => {
  assert.equal(isUsableMac('00:00:00:00:00:00'), false);
  assert.equal(isUsableMac('ff:ff:ff:ff:ff:ff'), false);
  assert.equal(isUsableMac('01:00:5e:00:00:01'), false, '组播首字节最低位=1');
  assert.equal(isUsableMac('8c:e9:ee:eb:79:a4'), true);
});

test('本地管理 MAC（随机化）能被识别', () => {
  assert.equal(isLocallyAdministered('8c:e9:ee:eb:79:a4'), false, '厂商烧录');
  assert.equal(isLocallyAdministered('a6:ea:8b:25:db:6d'), true, 'Android 随机 MAC');
  assert.equal(isLocallyAdministered('02:42:ac:11:00:02'), true);
});

test('虚拟网卡名 / 虚拟 OUI 被识别', () => {
  for (const n of ['lo', 'docker0', 'br-1a2b3c', 'veth7f3a1', 'virbr0', 'vmnet1', 'tun0', 'wg0', 'zt3ab', 'utun3']) {
    assert.equal(isVirtualName(n), true, `${n} 应判为虚拟网卡`);
  }
  for (const n of ['wlo1', 'eth0', 'enp3s0', 'wlan0', 'en0']) {
    assert.equal(isVirtualName(n), false, `${n} 应判为物理网卡`);
  }
  assert.equal(isVirtualOui('02:42:00:11:22:33'), true, 'Docker');
  assert.equal(isVirtualOui('52:54:00:aa:bb:cc'), true, 'QEMU');
  assert.equal(isVirtualOui('00:0c:29:aa:bb:cc'), true, 'VMware');
  assert.equal(isVirtualOui('8c:e9:ee:eb:79:a4'), false);
});

console.log('\n[2] 多网卡 / 单网卡 / 虚拟网卡');

test('单网卡：只有一块物理网卡', () => {
  const c = classifyInterfaces({ wlo1: [iface('8c:e9:ee:eb:79:a4')] });
  assert.deepEqual(c.strong, ['8c:e9:ee:eb:79:a4']);
  assert.deepEqual(c.weak, []);
});

test('多网卡同设备：顺序无关，集合一致', () => {
  const a = classifyInterfaces({
    eth0: [iface('00:e0:4c:bd:bd:7b')],
    wlo1: [iface('8c:e9:ee:eb:79:a4')],
  });
  const b = classifyInterfaces({
    wlo1: [iface('8C-E9-EE-EB-79-A4')],
    eth0: [iface('00:E0:4C:BD:BD:7B')],
  });
  assert.deepEqual(a.strong, b.strong);
  assert.deepEqual(a.strong, ['00:e0:4c:bd:bd:7b', '8c:e9:ee:eb:79:a4']);
  assert.equal(fingerprintFromMacs(a.strong), fingerprintFromMacs(b.strong));
});

test('同一网卡被枚举两次（IPv4+IPv6）不产生两个 MAC', () => {
  const c = classifyInterfaces({
    wlo1: [iface('8c:e9:ee:eb:79:a4', 'IPv4'), iface('8c:e9:ee:eb:79:a4', 'IPv6')],
  });
  assert.deepEqual(c.strong, ['8c:e9:ee:eb:79:a4']);
});

test('虚拟网卡（docker0/veth/br）全部被排除', () => {
  const c = classifyInterfaces({
    lo: [iface('00:00:00:00:00:00')],
    docker0: [iface('02:42:53:1b:9c:7e')],
    'br-9f2a1c': [iface('02:42:aa:bb:cc:dd')],
    veth1a2b3c: [iface('7e:11:22:33:44:55')],
    virbr0: [iface('52:54:00:11:22:33')],
    wlo1: [iface('8c:e9:ee:eb:79:a4')],
  });
  assert.deepEqual(c.strong, ['8c:e9:ee:eb:79:a4'], '只留物理网卡');
  assert.deepEqual(c.weak, []);
  // 每块虚拟网卡都要有丢弃记录，且理由是「虚拟网卡名」（lo 先命中名字规则）
  const droppedNames = c.dropped.map((d) => d.name).sort();
  assert.deepEqual(droppedNames, ['br-9f2a1c', 'docker0', 'lo', 'veth1a2b3c', 'virbr0']);
  assert.ok(c.dropped.every((d) => d.why === 'virtual-name'), '理由统一为 virtual-name');
  // 全零 MAC 无论如何都进不了指纹（双重保险：名字规则 + isUsableMac）
  assert.equal(isUsableMac('00:00:00:00:00:00'), false);
});

test('名字正常但 OUI 是虚拟厂商的网卡也被排除', () => {
  const c = classifyInterfaces({
    eth0: [iface('00:0c:29:aa:bb:cc')],       // VMware，但名字像物理网卡
    eth1: [iface('8c:e9:ee:eb:79:a4')],
  });
  assert.deepEqual(c.strong, ['8c:e9:ee:eb:79:a4']);
  assert.ok(c.dropped.some((d) => d.why === 'virtual-oui'));
});

test('只有随机 MAC（Android）时降级到 A2 弱锚点', () => {
  const c = classifyInterfaces({ wlan0: [iface('a6:ea:8b:25:db:6d')] });
  assert.deepEqual(c.strong, []);
  assert.deepEqual(c.weak, ['a6:ea:8b:25:db:6d']);
  const fp = fingerprintFromMacs(c.weak, 'A2');
  assert.ok(fp.startsWith(`${FP_VERSION}-A2-`), fp);
});

test('强弱混在一起时，强锚点优先、弱锚点不进指纹', () => {
  const c = classifyInterfaces({
    eth0: [iface('00:e0:4c:bd:bd:7b')],
    wlan0: [iface('a6:ea:8b:25:db:6d')],
  });
  assert.deepEqual(c.strong, ['00:e0:4c:bd:bd:7b']);
  assert.deepEqual(c.weak, ['a6:ea:8b:25:db:6d']);
  const fpA = fingerprintFromMacs(c.strong, 'A1');
  const fpAll = fingerprintFromMacs([...c.strong, ...c.weak], 'A1');
  assert.notEqual(fpA, fpAll, '弱锚点不应混进强指纹');
});

console.log('\n[3] MAC 完全拿不到时的降级');

test('MAC 全是虚拟网卡 ⇒ 降级到 machine-id（B 层）', () => {
  const { dir, file } = tmpStore();
  const r = loadOrCreateFingerprint({
    storePath: file,
    ifaces: { docker0: [iface('02:42:00:00:00:01')], lo: [iface('00:00:00:00:00:00')] },
    machineId: 'AD8DEEDA5F1B43DA9B4D8D13B2DBE165',
    hostname: 'host-a', platform: 'linux', arch: 'x64',
  });
  assert.equal(r.tier, 'B');
  assert.ok(r.fp.startsWith(`${FP_VERSION}-B-`), r.fp);
  assert.deepEqual(r.macs, []);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('MAC 拿不到 + 无 machine-id ⇒ 降级到 hostname（C 层）', () => {
  const { dir, file } = tmpStore();
  const r = loadOrCreateFingerprint({
    storePath: file,
    ifaces: {},
    machineId: null,
    hostname: 'host-a', platform: 'linux', arch: 'x64',
  });
  assert.equal(r.tier, 'C');
  assert.ok(r.fp.startsWith(`${FP_VERSION}-C-`), r.fp);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('MAC 与 machine-id 全拿不到 + 无 hostname ⇒ fp=null（诚实，不编）', () => {
  const { dir, file } = tmpStore();
  const r = loadOrCreateFingerprint({ storePath: file, ifaces: {}, machineId: null, hostname: '' });
  assert.equal(r.fp, null);
  assert.equal(r.tier, 'none');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('B/C 层指纹对同一输入稳定、不同输入不同', () => {
  const a = fingerprintFromFallback({ machineId: 'abc123' });
  const b = fingerprintFromFallback({ machineId: 'ABC123' });
  assert.equal(a, b, '大小写不敏感');
  const c = fingerprintFromFallback({ machineId: 'abc124' });
  assert.notEqual(a, c);
  const h1 = fingerprintFromFallback({ machineId: null, hostname: 'node-a', platform: 'win32', arch: 'x64' });
  const h2 = fingerprintFromFallback({ machineId: null, hostname: 'node-a', platform: 'linux', arch: 'x64' });
  assert.notEqual(h1, h2);
});

console.log('\n[4] 重启不变 / node_id 变化不变');

test('重启后从盘上读回同一个指纹（即使网卡集合变了）', () => {
  const { dir, file } = tmpStore();
  const first = loadOrCreateFingerprint({
    storePath: file,
    ifaces: { wlo1: [iface('8c:e9:ee:eb:79:a4')], eth0: [iface('00:e0:4c:bd:bd:7b')] },
    hostname: 'host-a',
  });
  assert.equal(first.source, 'computed');

  // 「重启」：这次只枚举到无线网卡（有线拔了），node_id 也会变
  const second = loadOrCreateFingerprint({
    storePath: file,
    ifaces: { wlo1: [iface('8c:e9:ee:eb:79:a4')] },
    hostname: 'host-a-renamed',
  });
  assert.equal(second.source, 'store');
  assert.equal(second.fp, first.fp, '盘上指纹优先 ⇒ 重启不变');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('node_id 变了但指纹没变（指纹与 node_id 解耦）', () => {
  const { dir, file } = tmpStore();
  const ifaces = { wlo1: [iface('8c:e9:ee:eb:79:a4')] };
  const a = loadOrCreateFingerprint({ storePath: file, ifaces });
  const b = loadOrCreateFingerprint({ storePath: file, ifaces });   // 同盘同网卡
  assert.equal(a.fp, b.fp);
  // 两台「不同 node_id」但同硬件 ⇒ 指纹相同 ⇒ 可判定为同一设备
  const nodes = [
    { id: 'node-old-id', fingerprint: a.fp, addr: '192.168.1.130', lastSeen: 1000 },
    { id: 'node-new-id', fingerprint: b.fp, addr: '192.168.0.100', lastSeen: 2000 },
  ];
  const { merged, duplicates } = dedupeByFingerprint(nodes);
  assert.equal(merged.length, 1, '同指纹合并成一条');
  assert.equal(duplicates.length, 1);
  assert.equal(duplicates[0].kept, 'node-new-id', '保留 lastSeen 最新的');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('reset=true 才重算（换主板/重装场景）', () => {
  const { dir, file } = tmpStore();
  const a = loadOrCreateFingerprint({ storePath: file, ifaces: { wlo1: [iface('8c:e9:ee:eb:79:a4')] } });
  const b = loadOrCreateFingerprint({
    storePath: file, ifaces: { wlo1: [iface('00:e0:4c:bd:bd:7b')] }, reset: true,
  });
  assert.equal(b.source, 'computed');
  assert.notEqual(a.fp, b.fp);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('落盘文件损坏时不崩，回到现算', () => {
  const { dir, file } = tmpStore();
  fs.writeFileSync(file, '{ not json');
  const r = loadOrCreateFingerprint({ storePath: file, ifaces: { wlo1: [iface('8c:e9:ee:eb:79:a4')] } });
  assert.equal(r.source, 'computed');
  assert.ok(r.fp);
  fs.rmSync(dir, { recursive: true, force: true });
});

console.log('\n[5] 按指纹去重合并');

test('不同指纹的两台设备不会被合并', () => {
  const nodes = [
    { id: 'node-a', fingerprint: 'nfp1-A1-aaa', lastSeen: 2000 },
    { id: 'phone', fingerprint: 'nfp1-A1-bbb', lastSeen: 3000 },
  ];
  const { merged, duplicates } = dedupeByFingerprint(nodes);
  assert.equal(merged.length, 2);
  assert.equal(duplicates.length, 0);
});

test('没指纹的记录绝不瞎合并', () => {
  const nodes = [
    { id: 'a', fingerprint: '', lastSeen: 1000 },
    { id: 'b', fingerprint: null, lastSeen: 2000 },
  ];
  const { merged } = dedupeByFingerprint(nodes);
  assert.equal(merged.length, 2, '两条都保留');
});

test('合并时保留全部 id 与地址，addr 取最新的', () => {
  const nodes = [
    { id: 'ghost-old', fingerprint: 'nfp1-A1-x', addr: '192.168.1.201', lastSeen: 1000 },
    { id: 'real-new', fingerprint: 'nfp1-A1-x', addr: '192.168.0.100', wanUrl: 'https://a.example.com', lastSeen: 5000 },
  ];
  const { merged } = dedupeByFingerprint(nodes);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].id, 'real-new');
  assert.equal(merged[0].addr, '192.168.0.100');
  assert.deepEqual(merged[0].aliases.sort(), ['ghost-old', 'real-new']);
  assert.deepEqual(merged[0].addrs.sort(), ['192.168.0.100', '192.168.1.201']);
  assert.deepEqual(merged[0].wanUrls, ['https://a.example.com']);
});

test('合并后 online 按心跳新鲜度算', () => {
  const now = 100_000;
  const nodes = [
    { id: 'x1', fingerprint: 'nfp1-A1-y', lastSeen: now - 500_000 },
    { id: 'x2', fingerprint: 'nfp1-A1-y', lastSeen: now - 1000 },
  ];
  const { merged } = dedupeByFingerprint(nodes, { now, ttlMs: 90_000 });
  assert.equal(merged[0].online, true);
});

console.log('\n[6] 僵尸清理 / 换网段');

test('心跳超 24h 的僵尸被清', () => {
  const now = Date.now();
  const r = shouldEvict({ id: 'z', lastSeen: now - 25 * 3600_000 }, { now });
  assert.equal(r.evict, true);
  assert.equal(r.why, 'stale');
});

test('心跳刚超时（<24h）不清，只标离线', () => {
  const now = Date.now();
  const r = shouldEvict({ id: 'z', lastSeen: now - 10 * 60_000 }, { now });
  assert.equal(r.evict, false);
});

test('旧网段地址 + 无 wanUrl ⇒ 换网段后清掉', () => {
  const now = Date.now();
  const r = shouldEvict(
    { id: 'old', addr: '192.168.1.201', lastSeen: now - 60_000 },
    { now, selfAddrs: ['192.168.0.100'] },
  );
  assert.equal(r.evict, true);
  assert.equal(r.why, 'foreign-subnet-no-wan');
});

test('旧网段地址 + 有 wanUrl ⇒ 保留（走公网）', () => {
  const now = Date.now();
  const r = shouldEvict(
    { id: 'node-a', addr: '192.168.1.17', wanUrl: 'https://x.example.com', lastSeen: now - 60_000 },
    { now, selfAddrs: ['192.168.0.100'] },
  );
  assert.equal(r.evict, false);
});

test('同网段地址不清', () => {
  const now = Date.now();
  const r = shouldEvict({ id: 'phone', addr: '192.168.0.103', lastSeen: now - 60_000 }, { now, selfAddrs: ['192.168.0.100'] });
  assert.equal(r.evict, false);
});

test('★ 黑名单已彻底删除：shouldEvict 不再接受 forgotten 参数', () => {
  // 「不是不要黑名单这个垃圾东西吗」
  // 参数已从签名里删掉 —— 故意传一个，验证它被完全忽略
  const now = Date.now();
  const r = shouldEvict({ id: '__test_del', addr: '192.168.0.99', lastSeen: now },
                        { now, forgotten: ['__test_del'] });
  assert.equal(r.evict, false, '同网段 + 心跳新鲜 ⇒ 不清（黑名单参数被忽略）');
});

test('同网段判定：/24', () => {
  assert.equal(sameSubnet24('192.168.0.100', '192.168.0.103'), true);
  assert.equal(sameSubnet24('192.168.0.100', '192.168.1.17'), false);
  assert.equal(sameSubnet24('192.168.0.100', '10.0.0.1'), false);
  assert.equal(inAnySubnet24('192.168.1.17', ['192.168.0.100', '10.0.0.5']), false);
  assert.equal(inAnySubnet24('10.0.0.9', ['192.168.0.100', '10.0.0.5']), true);
  assert.equal(sameSubnet24('fe80::1', 'fe80::2'), false, 'IPv6 不参与 /24 比对');
});

console.log('\n[7] reconcileDevices 一把梭');

test('去重 + 清理一起跑（复刻实测现场）', () => {
  const now = Date.now();
  const nodes = [
    // 幽灵：旧网段、已遗忘、僵尸
    { id: '__test_del', fingerprint: 'nfp1-A1-ghost', addr: '192.168.1.201', lastSeen: now - 171_000_000 },
    // node-a：旧网段但有公网地址 ⇒ 保留
    { id: 'win-node-a', fingerprint: 'nfp1-A1-node-a', addr: '192.168.1.17', wanUrl: 'https://node-a.example.com', lastSeen: now - 2_000_000 },
    // 手机：同网段、在线
    { id: 'phone-8ca45522', fingerprint: 'nfp1-A1-phone', addr: '192.168.0.103', lastSeen: now - 1000 },
    // 手机换 id 后的重复记录
    { id: 'phone-new-id', fingerprint: 'nfp1-A1-phone', addr: '192.168.0.103', lastSeen: now - 500 },
  ];
  const { kept, evicted, duplicates } = reconcileDevices(nodes, {
    now, selfAddrs: ['192.168.0.100'],
  });
  const ids = kept.map((n) => n.id).sort();
  assert.deepEqual(ids, ['phone-new-id', 'win-node-a'], '幽灵清掉、手机两条并一条、node-a 留着');
  assert.equal(evicted.length, 1);
  assert.equal(evicted[0].id, '__test_del');
  // ★ 幽灵靠客观判据清（不靠黑名单）：这条数据 47 小时没心跳 ⇒ stale 先命中；
  //   它同时也是「旧网段 + 无 wanUrl」，两个判据都成立。
  assert.ok(['stale', 'foreign-subnet-no-wan'].includes(evicted[0].why),
    `幽灵必须靠客观判据清，实际 why=${evicted[0].why}`);
  assert.equal(duplicates.length, 1);
  assert.equal(duplicates[0].kept, 'phone-new-id');
});

test('真实网卡自检：本机至少能算出一个指纹', () => {
  const r = loadOrCreateFingerprint({ storePath: null });
  // 这台机器必须有 wlo1；万一在容器里跑，允许 B/C 层，但不允许 null
  assert.ok(r.fp, '本机必须能算出指纹');
  assert.ok(['A1', 'A2', 'B', 'C'].includes(r.tier), `tier=${r.tier}`);
});

test('stableMacKey 去重排序', () => {
  assert.equal(stableMacKey(['b0:00:00:00:00:01', 'a0:00:00:00:00:02', 'b0:00:00:00:00:01']), 'a0:00:00:00:00:02,b0:00:00:00:00:01');
  assert.equal(stableMacKey([]), '');
});

console.log(`\n${'─'.repeat(60)}`);
console.log(`通过 ${pass} · 失败 ${fail}`);
if (fail) {
  console.log('\n失败明细：');
  for (const f of failures) console.log(`  ✗ ${f.name}\n    ${f.err.stack?.split('\n').slice(0, 4).join('\n    ')}`);
  process.exit(1);
}
console.log('全绿');
