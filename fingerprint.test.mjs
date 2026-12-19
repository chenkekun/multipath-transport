// 纯 JS 单测：node net-identity/fingerprint.test.mjs
// 不起服务、不碰 ~/.config、不改任何现有文件。
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  FP_VERSION,
  normalizeMac,
  isUsableMac,
  isLocallyAdministered,
  isVirtualName,
  isVirtualOui,
  classifyInterfaces,
  stableMacKey,
  fingerprintFromMacs,
  fingerprintFromFallback,
  loadOrCreateFingerprint,
  dedupeByFingerprint,
  shouldEvict,
  sameSubnet24,
  inAnySubnet24,
  reconcileDevices,
} from './fingerprint.mjs';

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
