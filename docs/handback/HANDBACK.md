# TSI DX Node 0.4: hand-back note

Branch `v0.4` of this repository. The commit id and the vectors-checkout id go in the table at the bottom when the hand-back is sent; a `0.4.0` tag is made only on the maintainer's word.

Contents: 1 build and run, 2 the gate, 3 what is not covered, 4 manual console checklist, 5 where the rest is.

## 1. Build and run

**Needs:** JDK 17, Maven, Docker with Compose v2, `curl`, `jq`, `openssl`, `base64`. The first `mvn test` downloads an embedded Postgres.

```bash
mvn test                                              # unit tests (233 methods, 1 skipped)
mvn -q clean package -DskipTests && docker build -t tsi-dx-node:v0.4-dev .
docker network create tsi-p2p-net                     # once
cd examples/scripts && ./stack.sh reset && ./stack.sh up && ./run-all.sh
```

`run-all.sh` runs steps 01 to 11 on two nodes (A: data fiduciary on :8082, B: data processor on :8083) and ends with "All example steps passed". It takes about 15 minutes; step 07 stops and starts node B.

**Database.** Postgres (the Compose image is `postgres:15-alpine`), one database per node, one node process per database. `db/01_init.sql` to `db/09_node_keys.sql` run in order on a **fresh** volume (Compose mounts `db/` into `docker-entrypoint-initdb.d`). There is no upgrade from a 0.3 database: use a new volume. A database made earlier in 0.4 development needs the later files applied by hand (`psql -f db/0N_*.sql`).

**Role at init.** First-time setup (`/init.html`, or `registeradmin` with `node_role`) takes the node role `DF`, `DP` or `CM`. It is stored in `node_config`, a database trigger refuses any later change or delete, and the registry must list the node with the same role or the node reconciles nothing. Setup is refused without `TSI_DX_NODE_BOOTSTRAP_TOKEN`.

**Settings** (all environment variables):

| Variable | Meaning |
|---|---|
| `TSI_DX_NODE_MODE` | Required. `test` or `production`. Must equal the registry snapshot's `environment`, in both directions. |
| `TSI_DX_NODE_REGISTRY_FILE` | Path to the signed registry snapshot (JWS). |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | Path to the JWKS file holding the registry signer's public key. Only this key is trusted. |
| `TSI_DX_NODE_PROFILE_DIR` | Directory holding the profile (services, schemas, terms). |
| `TSI_DX_NODE_REGISTRY_POLL_SECONDS` | Refresh interval; a snapshot is also refreshed at half its validity. |
| `TSI_DX_NODE_BRAND_NAME` | Optional. Display name for the console, any length. Unset keeps "TSI DX Node". |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default) or `http`. `http` is accepted **only** in test mode. |
| `TSI_DX_NODE_BOOTSTRAP_TOKEN`, `TSI_DX_NODE_JWT_SECRET` | Set both before exposing a node. |

With the registry file, trust root and profile directory not all set, the node refuses every peer call (fail closed).

**Test mode.** `TSI_DX_NODE_MODE=test` accepts only a snapshot with `environment: test`; its key ids must start `test-`, and a production snapshot may not use that prefix (D9). Every console page shows a test-mode banner. A production node refuses a test snapshot and the reverse.

**Scheme per environment.** Local example stack: `http`, test mode. Anything else: `https` (the default), production mode, real certificates. mTLS at the connector is Phase 4 (C13); until then place the node behind a TLS terminator.

**Local registry.** The example scripts make a test registry with `DevRegistryTool` (test sources, local use only). It is not a registry service and must not be used for production.

## 2. The gate

Spec gate (`DX-NODE-UNIT-TESTS.md` section 5):

| # | Condition | State |
|---|---|---|
| 1 | Every Gate test passes | **Met.** 86 of 87 Gate tests pass. The one open, `UT-AUD-01`, waits on the trace schema, a spec-side deliverable that gate item 1 excepts. `UT-REL-12` is reclassified (approved): not Gate for the node, moved to the reference application |
| 2 | `UT-ART-12` passes against the vectors checkout | **Pass, narrowed** as the author proposed: the artefact-layer vectors only (22 valid, 22 invalid; `SharedVectorsTest`, `-Dconformance.dir`). The explicit file list is still to be agreed. The rest is run by the other team at conformance |
| 3 | The seven negative scenarios (section 4 of the spec list) | Pass (`UT-ROL-03/04/06/07/11`, `UT-REG-04/07`) |
| 4 | `UT-PRT-05` to `07` | Pass |
| 5 | `run-all.sh` green on the registry flow | **Pass** from a freshly reset stack (steps 01 to 11, 190 checks) |
| 6 | Report, commit id, vectors commit id | Report: [test-report.md](test-report.md) (regenerate with `docs/handback/make_test_report.py`). Ids below. |

Per-test PASS / FAIL / NOT-COVERED-YET: [test-report.md](test-report.md). Spike answers (S1 to S7; S8 timings: one data point, about 130 ms for a sync call between the two nodes): [../plan/DX-NODE-SPIKES.md](../plan/DX-NODE-SPIKES.md).

## 3. What is not covered

Gate tests (1 of 87):

- `UT-AUD-01` audit export against the trace schema. The schema is the author's to supply before Phase 2. The export is a provisional format (`version: 0.4-provisional`), no payloads.

Reclassified: `UT-REL-12` (idempotent handlers) is no longer Gate for the node, by agreement of the maintainer and the spec author. The handlers belong to the application, so the test moves to the reference application and demo (GAPS A17). The parts the node owns are tested.

Other: `UT-REG-10` (successor routing, D8, test written and disabled), `UT-PRO-11` (auto-accept), `UT-ART-09` (refresh on unknown kid), `UT-REL-05`, `UT-REL-11`, `UT-AUD-04` (banner, on the checklist below), `UT-KEY-04` and `UT-TLS-01` to `03` (Phase 4).

The report lists 111 spec tests, of which 87 are Gate after that change; the rest are not Gate.

Also unproven or open:

- The console has no UI tests and is not in the gate. Section 4 is a manual check, to be clicked through once before Phase 1 starts; the author accepts it for now.
- Private keys (identity and artefact) are stored as plain PEM until C13.
- The node does not compare its own registry entry with its local keys.
- CSV data contracts are not checked for the basis and handle rules (the spec defines them for JSON only).
- `ChainVerifier` checks signatures, the event and receipt chains, the state path and the PCA window. It does not do JSON Schema validation, relay coverage, or the rights, sharing and lifecycle packs.
- Waiting on the spec author: the first profile, the envelope schema, D8, the REST status for each error code, and whether `ERR_DEADLINE_EXCEEDED` stays node-only.

## 4. Manual console checklist

Run against the example stack (`./stack.sh up`, then steps 01 and 02) with node A on `http://localhost:8082`. Tick each line. The API behind every page is covered by the unit tests and the example scripts; this checks what they cannot see.

**All pages**
- [ ] A red test-mode banner is at the top (`web/banner.js`); it is absent when the node runs in production mode.
- [ ] The sidebar has no Consent link; the Partnerships section leads only to the registry view.
- [ ] Signed out, every page except login, init and password reset sends you to login.

**Setup (`init.html`)** (fresh node)
- [ ] The Node Role selector is required and says it is permanent.
- [ ] Setup without the setup token is refused with a clear message.

**Login and password reset**
- [ ] Login works; a wrong password is refused; password reset sends the user to the reset page.

**Dashboard**
- [ ] Shows the node role and the registry status (snapshot `seq`, environment, valid until).
- [ ] With the registry file removed or expired, the status turns red and says the node fails closed.

**Partners (registry view)**
- [ ] Lists nodes from the registry, read-only: no create, accept or terminate buttons.
- [ ] Refresh Registry works and updates the snapshot `seq`.
- [ ] A suspended or revoked entry shows as Inactive after a refresh, no restart.

**Data Contracts**
- [ ] Profile contracts appear read-only with a Profile label and version; `Retired` shows as a status.
- [ ] New Contract is hidden on a CM node and offered on DF and DP.
- [ ] The sync wizard has a response-schema field; the inspector shows it.
- [ ] A new sync contract shows the responder secret once; reopening shows `sync_responder_auth: true` and no secret.
- [ ] Rotate responder secret shows the new secret once.

**Data Transfers**
- [ ] A CM node does not show the send screen.
- [ ] The Arrivals tab lists received transfers in order.
- [ ] A failed transfer shows its attempt count and reason, and Resend puts it back to Pending.

**API Keys**
- [ ] Setting a webhook URL shows its signing secret once; setting it again shows a new one.

**Audit**
- [ ] The log lists events and searches by text.
- [ ] Entering a trace id and pressing Export downloads the trace file, and a `AUDIT_EXPORTED` event appears.
- [ ] The export holds no payloads and carries the node mode.

**Settings**
- [ ] Node Keys: Generate transport key shows the public JWK; no private key is shown.
- [ ] Artefact keys: Generate, Rotate and Retire work; a retired key stays listed as Retired.
- [ ] In test mode, key ids default to `test-art-...`; a key id without `test-` is refused.
- [ ] Export registry keys downloads the node's public keys.

**Users**
- [ ] Add, change and remove a user; role-based access still applies.

## 5. Where the rest is

Design: [../design/architecture.md](../design/architecture.md). Registry and profile: [../guides/registry-and-profile-guide.md](../guides/registry-and-profile-guide.md). Message formats: [../guides/message-formats-guide.md](../guides/message-formats-guide.md). Integration: the [synchronous](../guides/synchronous-integration-guide.md) and [asynchronous](../guides/asynchronous-integration-guide.md) guides. Security: [../guides/security-hardening-guide.md](../guides/security-hardening-guide.md). Changes: [../../CHANGELOG.md](../../CHANGELOG.md). Plan and progress: [../plan/v0.4-dpdp-interop-reference-node.md](../plan/v0.4-dpdp-interop-reference-node.md).

| Item | Value |
|---|---|
| Source commit | _fill in at hand-back_ |
| Spec vectors checkout commit | _fill in at hand-back_ |
| Date | _fill in at hand-back_ |
