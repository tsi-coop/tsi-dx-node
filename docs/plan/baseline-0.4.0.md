# Baseline: tsi-dx-node v0.4.0

Recorded 27 December 2026 on `b6fa6f5`, before any 0.5.0 change, with `dpdp-interop-spec` at `b892cab`. Java 17, Maven 3.8.7, Docker 29.2.1.

| Check | Result |
|---|---|
| `mvn test -Dconformance.dir=../dpdp-interop-spec/conformance` | 246 run, 0 failures, 0 errors, 1 skipped (`@Disabled` successor routing, spec decision D8) |
| `examples/scripts/run-all.sh` | **Fails at step 11**: it looks for `web/partners.html`, removed in v0.4. Steps 1 to 10 pass. Step 11 passes with `registry` in place of `partners` |
| `dpdp-interop-spec/reference/run-demo.sh` | Passes. Verifier `PASS`; the tamper test fails `RLY-002, SIG-002` as intended; node checks 11 PASS, 0 FAIL, 2 KNOWN-GAP (`DL-008`, `BLD-002`) |

## How it was run

Image `tsi-dx-node:baseline-0.4`, built from a clean export of the commit. The stacks ran from scratch copies with their own project names, networks, volumes and ports, because other stacks were running on the machine.

`stack.sh`, `run-demo.sh`, their compose files and ports use fixed names, so a second copy on one machine collides with the first. `run-demo.sh` also removes any earlier `dpdp-demo-*` containers and volumes.
