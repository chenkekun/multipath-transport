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

export const FP_VERSION = 'nfp1';

/** 指纹文件里除 fp 之外要留的溯源字段 */
export const FP_STORE_VERSION = 1;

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
export function normalizeMac(m) {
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
export function isUsableMac(m) {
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
export function isLocallyAdministered(m) {
  const n = normalizeMac(m);
  if (!n) return false;
  const first = parseInt(n.slice(0, 2), 16);
  return !!(first & 0x02);
}

export function isVirtualOui(m) {
  const n = normalizeMac(m);
  return !!n && VIRTUAL_OUI.has(n.slice(0, 8));
}

/** 网卡名看着像虚拟网卡 */
export function isVirtualName(name) {
  return VIRTUAL_NAME_RE.test(String(name ?? '').trim());
}

// ── 网卡分类 ────────────────────────────────────────────────────────

/**
 * 把 os.networkInterfaces() 的输出（或等价结构）分成强弱两档物理 MAC。
 *
 * @param {Record<string, Array<{mac?:string, internal?:boolean, family?:string|number}>>} ifaces
 * @returns {{ strong: string[], weak: string[], dropped: Array<{name:string, mac:string|null, why:string}> }}
 */
export function classifyInterfaces(ifaces = {}) {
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
export function stableMacKey(macs) {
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
export function fingerprintFromMacs(macs, tier = 'A1') {
  const key = stableMacKey(macs);
  if (!key) return null;
  return `${FP_VERSION}-${tier}-${digest(`${tier}|${key}`)}`;
}

/**
 * 降级指纹（B/C 层）。
 * @param {{machineId?:string|null, hostname?:string, platform?:string, arch?:string}} o
 */
export function fingerprintFromFallback({ machineId = null, hostname = '', platform = '', arch = '' } = {}) {
  const mid = String(machineId ?? '').trim().toLowerCase();
  if (mid) return `${FP_VERSION}-B-${digest(`B|${mid}`)}`;
  const h = String(hostname ?? '').trim().toLowerCase();
  if (!h) return null;
  return `${FP_VERSION}-C-${digest(`C|${h}|${platform}|${arch}`)}`;
}

// ── 落盘锁定（重启不变 / 插拔网卡不变 / 换网段不变）─────────────────

export const DEFAULT_STORE_NAME = 'device-fingerprint.json';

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
export function loadOrCreateFingerprint({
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
export function probeMachineId() {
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
export function dedupeByFingerprint(nodes, { now = Date.now(), ttlMs = 90_000, idOf = (n) => String(n?.id ?? '') } = {}) {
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
export function isFresh(n, { now = Date.now(), ttlMs = 90_000 } = {}) {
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
export function shouldEvict(n, {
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
export function sameSubnet24(a, b) {
  const pa = ipv4Parts(a);
  const pb = ipv4Parts(b);
  if (!pa || !pb) return false;
  return pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2];
}

export function inAnySubnet24(addr, addrs) {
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
export function reconcileDevices(nodes, opts = {}) {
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
