# Design Notes

## Why a set of MAC addresses, not one

A single MAC drifts with the active interface on multi-NIC hosts. A sorted set of physical MACs, persisted once, keeps identity stable across restarts, hot-plug and subnet changes.

## WAN reachability is tracked separately

A node can be unreachable over the public address while still reachable on the local network. The probe records reachability separately and leaves the offline decision to a combined check.

## Slow links stay in the pool

Dropping slow links reduces path diversity. Weighted allocation keeps the slow link alive with fewer fragments, which improves resilience and overall throughput.
