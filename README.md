# multipath-transport

**Zero-dependency Node.js building blocks for multi-device clusters: stable device fingerprints, WAN liveness probing, and multipath fragment transport.**

[![verify](https://github.com/chenkekun/multipath-transport/actions/workflows/verify.yml/badge.svg)](https://github.com/chenkekun/multipath-transport/actions/workflows/verify.yml)
![node](https://img.shields.io/badge/node-18%2B-green)
![deps](https://img.shields.io/badge/dependencies-zero-green)
![license](https://img.shields.io/badge/license-Research-blue)
[![status](https://img.shields.io/badge/status-CI%20passing-2ea44f)](docs/status.md)

**English** | [简体中文](README.zh-CN.md)

Zero external dependencies — pure functions with injectable inputs, verified by `node --test`. 96 assertions across three modules.

```bash
node fingerprint.test.mjs   # 33 assertions
node multipath.test.mjs     # 35 assertions
node wan-probe.test.mjs     # 28 assertions
```

## Highlights

- **Stable identity** — fingerprints are derived from tiered hardware anchors and persisted once; restarts, NIC hot-plug and subnet changes keep the same identity.
- **WAN-aware liveness** — probing a public address refreshes online state without conflating reachability with presence.
- **Speed-weighted multipath** — fragments are allocated by measured link speed; slow links keep a share of the payload instead of being dropped.
- **Fault-tolerant reassembly** — per-fragment retry, out-of-order arrival, dedup, and orphan reassignment when a link dies.
- **Testable by construction** — every function accepts injected inputs, so the full suite runs in memory.

## Modules

### `fingerprint.mjs` — stable device identity

A node's identity should not be its startup argument. This module derives a fingerprint from hardware anchors, tiered by reliability:

| Tier | Anchor | Notes |
|---|---|---|
| A1 | globally-administered physical NIC MAC set | preferred |
| A2 | locally-administered (randomized) MAC set | Android / privacy MACs |
| B | machine-id / product_uuid | when no MAC is usable |
| C | hostname + platform + arch | last resort |

- MACs are collected as a **sorted set**, not a single MAC — multi-NIC hosts don't drift when a different interface is up.
- Once computed, the fingerprint is **persisted and authoritative** (unless explicitly reset), so restarts, NIC hot-plug and subnet changes don't change identity.
- Virtual interfaces (docker/veth/bridge/tun…) are classified out.
- `dedupeByFingerprint` / `reconcileDevices` merge ghost records: same hardware appearing under multiple node ids collapses to one, with liveness TTL, subnet and WAN-address awareness.

### `wan-probe.mjs` — liveness over a public address

When two nodes sit on different LANs, UDP broadcast heartbeats and direct HTTP both fail. This module periodically `GET <wanUrl>/state`:

- success → refresh `lastSeen`, mark `online`, `link='wan'`, and learn the peer's node list;
- failure → only record `wanReach=false`; **never mark the node offline** on WAN failure alone (LAN may still work);
- read-only: GET only; on error, keep old values rather than inventing data;
- helpers for unroutable LAN addresses, online status with TTL, and preferred link selection.

### `multipath.mjs` — fragment across links by measured speed

A slow link is **not** dropped — it gets fewer fragments.

- A link pool where every link is usable in parallel; each link tracks RTT/throughput with EWMA and yields a weight.
- Payloads above a threshold are split into fragments carrying `{ transferId, seq, total }`; fragments are allocated by weight (speed 12 vs speed 1 → 12 vs 1 of 13 fragments).
- Receiver-side `Reassembler` handles out-of-order arrival, dedup, and per-fragment timeout/retry (only the missing fragment is retried, never the whole payload).
- If a link dies, its unfinished fragments are reassigned to live links (`reassignOrphans`); only when all links are gone does the transfer fail — with the missing sequence numbers reported.
- Small messages skip fragmentation and take the fastest link.

## Design notes

All functions take injectable inputs (`ifaces`, `machineId`, `now`, `send`, …) so tests run in-memory without touching the host or the network. Constants (fragment threshold/size/timeout, TTLs, EWMA alpha) are exported and documented at the top of each module.

## Quick start

```js
import { makeLink, sendMultipath } from './multipath.mjs';

const links = [
  makeLink({ name: 'lan',  kind: 'lan',  send: (f) => sendLan(f) }),
  makeLink({ name: 'wan',  kind: 'wan',  send: (f) => sendWan(f) }),
];
const result = await sendMultipath({ payload: buffer, links });
```

## Status

Self-contained building blocks. Each module is independently testable and intended to be wired into a host application's transport layer.

## Citation

```bibtex
@software{chen2026multipath,
  author  = {Chen, Kekun},
  title   = {multipath-transport: Device Fingerprints, WAN Probing and Multipath Fragment Transport},
  year    = {2026},
  version = {0.4.0},
  url     = {https://github.com/chenkekun/multipath-transport}
}
```

## License

Released under the Chen Kekun Research License — free for research, evaluation and learning; commercial use and redistribution require permission. See [LICENSE](LICENSE).
