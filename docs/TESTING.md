# Testing

```bash
node verify_all.mjs
```

`verify_all.mjs` runs all three demos, parses their output, asserts the counts against [RESULTS.md](../RESULTS.md), and exits non-zero on any mismatch.

## Individual demos

```bash
node demos/demo_fingerprint.mjs
node demos/demo_multipath.mjs
node demos/demo_wan-probe.mjs
```

CI runs `verify_all.mjs` on Node 18, 20 and 22.
