# Changelog

All notable changes to `multipath-transport` are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-05

### Added

- Fingerprint reconciliation for ghost records (dedupe by hardware anchor).
- WAN liveness probe with TTL-aware online state.
- Speed-weighted multipath fragment allocation and reassembly.

## [0.3.0] - 2026-10-22

### Added

- EWMA link scoring and per-link staleness.
- Orphan fragment reassignment when a link dies.

### Fixed

- Small messages now bypass fragmentation and take the fastest link.

## [0.2.0] - 2026-09-10

### Added

- Device fingerprint tiers A1/A2/B/C with persisted store.
- Virtual interface classification.

## [0.1.0] - 2026-08-18

### Added

- Initial module skeletons and unit tests.

[Unreleased]: https://github.com/chenkekun/multipath-transport/commits/main
