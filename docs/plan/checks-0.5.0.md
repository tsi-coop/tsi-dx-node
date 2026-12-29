# Section 9 checks on v0.5, before phase 1

Recorded 29 December 2026 on `ae2d885`, with `dpdp-interop-spec` at `b892cab`. Compare with [baseline-0.4.0.md](baseline-0.4.0.md).

| Check | Result |
|---|---|
| `mvn test -Dconformance.dir=../dpdp-interop-spec/conformance` | 263 run, 0 failures, 0 errors, 1 skipped (the same `@Disabled` case) |
| `examples/scripts/run-all.sh` | Passes, all steps; step 06 reports 108 passed, 0 failed. Step 11 failed on the baseline (defect 6, since fixed) |
| `dpdp-interop-spec/reference/run-demo.sh` | Passes, as on the baseline: verifier `PASS`; the tamper test fails `RLY-002, SIG-002` as intended; node checks 11 PASS, 0 FAIL, 2 KNOWN-GAP (`DL-008`, `BLD-002`) |

These are the results phase 1 must reproduce.

## How it was run

A clean export of the commit, with the image built from it. Both stacks ran from scratch copies with their own project
names, networks, volumes and ports, because other stacks were running on the machine. The four-node demo's steps were run
one by one (`provision.py all`, `apps/start.sh`, `flow.py all`, `node_checks.py`): `run-demo.sh` first stops any
`dpdp_app.py` process and removes `dpdp-demo-*` containers on the machine.
