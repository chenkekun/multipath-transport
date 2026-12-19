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
export const DEFAULT_TIMEOUT_MS = 8_000;

/**
 * GET 一个 URL，返回 { ok, status, json, error, ms }。永不抛。
 * @param {string} url
 * @param {{ timeoutMs?: number, agent?: object }} [o]
 */
export function probeJson(url, { timeoutMs = DEFAULT_TIMEOUT_MS, agent } = {}) {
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
export async function probeWanNode(n, { timeoutMs = DEFAULT_TIMEOUT_MS, path = '/state' } = {}) {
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
export async function probeAllWanNodes(nodes, { timeoutMs = DEFAULT_TIMEOUT_MS, concurrency = 4, skip } = {}) {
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
export function applyWanProbe(n, probe) {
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
export function isUnroutableLanAddr(addr) {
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
export function isOnline(n, { now = Date.now(), ttlMs = 90_000 } = {}) {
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
export function preferredLink(n) {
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
