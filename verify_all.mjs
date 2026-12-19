#!/usr/bin/env node
// Run every demo, parse its output, and assert the numbers published in RESULTS.md.
// Exit code is non-zero on any mismatch.
import { spawnSync } from 'node:child_process';

const HERE = new URL('.', import.meta.url).pathname;
const FAILURES = [];

function run(script) {
  const p = spawnSync(process.execPath, [script], { cwd: HERE, encoding: 'utf8' });
  return { rc: p.status, out: (p.stdout || '') + (p.stderr || '') };
}

function check(name, ok, detail) {
  console.log(`[${name}] ${ok ? 'PASS' : 'FAIL'}  ${detail}`);
  if (!ok) FAILURES.push(name);
}

function count(pattern, text) {
  const m = text.match(pattern);
  return m ? Number(m[1]) : null;
}

const d1 = run('demos/demo_fingerprint.mjs');
const p1 = count(/通过 (\d+) · 失败 (\d+)/, d1.out);
const f1 = count(/通过 \d+ · 失败 (\d+)/, d1.out);
check('1/3 device fingerprints', d1.rc === 0 && p1 === 33 && f1 === 0,
  `33 assertions, ${f1} failures`);

const d2 = run('demos/demo_multipath.mjs');
const p2 = count(/通过 (\d+) · 失败 (\d+)/, d2.out);
const f2 = count(/通过 \d+ · 失败 (\d+)/, d2.out);
check('2/3 multipath fragment transport', d2.rc === 0 && p2 === 35 && f2 === 0,
  `35 assertions, ${f2} failures`);

const d3 = run('demos/demo_wan-probe.mjs');
const p3 = count(/通过 (\d+) · 失败 (\d+)/, d3.out);
const f3 = count(/通过 \d+ · 失败 (\d+)/, d3.out);
check('3/3 WAN liveness probe', d3.rc === 0 && p3 === 28 && f3 === 0,
  `28 assertions, ${f3} failures`);

console.log();
if (FAILURES.length) {
  console.log(`${FAILURES.length} failed: ${FAILURES.join(', ')}`);
  process.exit(1);
}
console.log('3/3 passed');
