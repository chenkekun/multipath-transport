# Architecture Overview

## Modules

- `demos/demo_fingerprint.mjs` — derives a stable device identity from hardware anchors, persisted once and authoritative thereafter.
- `demos/demo_wan-probe.mjs` — periodically reads a peer's state endpoint over a public address without treating a failed probe as proof of absence.
- `demos/demo_multipath.mjs` — splits payloads into fragments, allocates them across links by measured speed, and reassembles them on the receiver.

## Testing strategy

All modules accept injected inputs (interfaces, clock, transport send function), so the test suite runs entirely in memory and never touches the host or the network.
