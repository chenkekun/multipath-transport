# Reproducible Results

All numbers below are produced by the self-contained demo scripts in `demos/` (Node.js standard library only, no network, no host state). Run each script with `node demos/<file>.mjs`, or run everything with `node verify_all.mjs`.

## 1. Stable device fingerprints

Script: `demos/demo_fingerprint.mjs` — 33 assertions, all in-memory.

| Check | Result |
|---|---:|
| Assertions passed | 33 |
| Assertions failed | 0 |

Covers: MAC normalization, usable/virtual MAC classification, tiered fingerprint derivation (A1/A2/B/C), persisted store authority, ghost-record deduplication and reconciliation.

## 2. Multipath fragment transport

Script: `demos/demo_multipath.mjs` — 35 assertions, fake in-memory links.

| Check | Result |
|---|---:|
| Assertions passed | 35 |
| Assertions failed | 0 |

Covers: speed-weighted fragment allocation, slow-link retention, out-of-order reassembly, dedup, per-fragment retry, orphan reassignment, and whole-transfer failure when all links are gone.

## 3. WAN liveness probe

Script: `demos/demo_wan-probe.mjs` — 28 assertions, local loopback HTTP server only.

| Check | Result |
|---|---:|
| Assertions passed | 28 |
| Assertions failed | 0 |

Covers: JSON probing, timeout handling, reachability vs. presence separation, TTL-aware online state, and preferred link selection.

## Environment

Node.js 18–22, standard library only. `verify_all.mjs` asserts every number in this file and exits non-zero on any mismatch.
