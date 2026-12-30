# TSI DX Node 0.5: release notes

How to build and run 0.5, what has been checked, what has not, and a manual console checklist. What changed since 0.4 is in the [Changelog](../../CHANGELOG.md). A `0.5.0` tag is made only on the maintainer's word.

Contents: 1 build and run, 2 checks, 3 what is not covered, 4 manual console checklist, 5 where the rest is.

## 1. Build and run

Needs: JDK 17, Maven, Docker with Compose v2, `curl`, `jq`, `openssl`, `base64`. The first `mvn test` downloads an embedded Postgres.

```bash
mvn test                                              # unit tests (285 tests, 1 skipped)
mvn -q clean package -DskipTests && docker build -t tsi-dx-node .
docker network create tsi-p2p-net                     # once
cd examples/scripts && ./stack.sh reset && ./stack.sh up && ./run-all.sh
```

`run-all.sh` runs steps 01 to 11 on two nodes (A: data fiduciary on :8082, B: data processor on :8083) and ends with "All example steps passed". It takes about 15 minutes; step 07 stops and starts node B.

Database. Postgres (the Compose image is `postgres:15-alpine`), one database per node, one node process per database. `db/01_init.sql` to `db/10_protocol.sql` run in order on a fresh volume (Compose mounts `db/` into `docker-entrypoint-initdb.d`). Scripts 01 to 09 are unchanged from 0.4; 10 stores the protocol. There is no upgrade from a 0.3 database: use a new volume. Moving an existing 0.4 node to 0.5 has not been tested.

Protocol and role at init. The protocol (`TSI_DX_NODE_PROTOCOL`) is stored at first setup and cannot be changed. First-time setup (`/init.html`, or `registeradmin` with `node_role`) takes the node role: on a DPDP node `DF`, `DP` or `CM`; a demo node has only `PARTNER`. It is stored in `node_config`, a database trigger refuses any later change or delete, and the registry must list the node with the same role or the node reconciles nothing. Setup is refused without `TSI_DX_NODE_BOOTSTRAP_TOKEN`.

Settings (all environment variables):

| Variable | Meaning |
|---|---|
| `TSI_DX_NODE_MODE` | Required. `test` or `production`. Must equal the registry snapshot's `environment`, in both directions. |
| `TSI_DX_NODE_PROTOCOL` | `demo` (default) or `dpdp`. |
| `TSI_DX_NODE_PROTOCOL_VERSION` | Optional; `1.0` only for both protocols. |
| `TSI_DX_NODE_REGISTRY_FILE` | Path to the signed registry snapshot (JWS). |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | Path to the JWKS file holding the registry signer's public key. Only this key is trusted. |
| `TSI_DX_NODE_PROFILE_DIR` | Directory holding the profile (services, schemas, terms). |
| `TSI_DX_NODE_REGISTRY_POLL_SECONDS` | Refresh interval; a snapshot is also refreshed at half its validity. |
| `TSI_DX_NODE_BRAND_NAME` | Optional. Display name for the console, any length. Unset keeps "TSI DX Node". |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default) or `http`. `http` is accepted only in test mode. |
| `TSI_DX_NODE_BOOTSTRAP_TOKEN`, `TSI_DX_NODE_JWT_SECRET` | Set both before exposing a node. |

With the registry file, trust root and profile directory not all set, the node refuses every peer call (fail closed).

Test mode. `TSI_DX_NODE_MODE=test` accepts only a snapshot with `environment: test`; its key ids must start `test-`, and a production snapshot may not use that prefix (D9). Every console page shows a test-mode banner. A production node refuses a test snapshot and the reverse.

Scheme per environment. Local example stack: `http`, test mode. Anything else: `https` (the default), production mode, real certificates. In production mode the two nodes also use mutual TLS, with the keys the registry lists. Nothing that ends TLS may sit between them.

Local registry. The example scripts make a test registry with `DevRegistryTool` (test sources, local use only). It is not a registry service and must not be used for production.

## 2. Checks

Run on 29 December 2026 on the 0.5 code:

| Check | Result |
|---|---|
| `mvn test` with the specification's vectors (`-Dconformance.dir`) | 267 tests, 0 failed, 1 skipped |
| `run-all.sh` on two freshly built nodes | All example steps pass (step 06: 108 passed, 0 failed) |
| The specification's four-node demo | Verifier passes; the tampered copy is refused (`RLY-002`, `SIG-002`); node checks 11 pass, 0 fail, 2 known gaps |

The spec gate (`DX-NODE-UNIT-TESTS.md` section 5) was last reported for 0.4: 86 of 87 Gate tests passing, `UT-AUD-01` open. [test-report.md](test-report.md) is that 0.4 report and has not been regenerated.

Not checked on the final 0.5 code:

- The partner demo. It passed its own tests before the module split and these fixes; the loan demo has been run between two machines, background verification and cyber assurance have not.
- Moving an existing 0.4 node to 0.5.

Run on 30 December 2026, after the demo pack and protocol selection were added, on copies with their own names and ports: unit tests (271, 1 skipped); `run-all.sh` on DPDP nodes; `demo.py run`, the screens, `join_test.py` for loan, bgv and cyber, and `loopback_test.py` on demo nodes; a demo database started as `dpdp` is refused. The specification's four-node DPDP demo also passed on this code: the verifier passes, the tampered copy is refused (`RLY-002`, `SIG-002`), node checks 11 pass, 0 fail, 2 known gaps. Not run on this code: the demos over real Cloudflare tunnels.

Run on 30 December 2026 after mutual TLS was added: unit tests (278, 0 failed, 1 skipped); example steps 01 to 10 on two nodes in production mode, with hand-made peer calls changed to send a client certificate and test key ids renamed (step 06: 108 passed, 0 failed); all 11 steps in test mode, where step 07 failed once on the restart timing below and then passed five times. The four-node demo and the partner demos were not run again.

Run on 30 December 2026 after the default pack became `demo` and the restart answer became `503`: unit tests (278, 0 failed, 1 skipped); all 11 steps in test mode on DPDP nodes; 30 transfers sent while node B restarted, all delivered (4 had first been answered `503`). The four-node demo, the partner demos and production mode were not run again.

Run on 30 December 2026 after port `8443` was limited to node-to-node calls: unit tests (280, 0 failed, 1 skipped); all 11 steps in test mode on DPDP nodes, with peers on `8443`; direct requests to `8443` for the console, login and Client API were refused. The four-node demo, the partner demos and production mode were not run again.

Run on 30 December 2026 after `production` mode began requiring a client certificate on port `8443`: unit tests (280, 0 failed, 1 skipped); example steps 01 to 10 on two nodes in production mode, with hand-made peer calls changed to send a client certificate and test key ids renamed (step 06: 108 passed, 0 failed); a caller with no certificate, or an unlisted one, could not connect. The four-node demo, the partner demos and test mode were not run again.

Run on 30 December 2026 after CSV reading was fixed: unit tests (285, 0 failed, 1 skipped), with the CSV cases going through the node's send and receive checks. No two-node run was made with CSV.

Run on 30 December 2026 on the code to be merged, on a copy with its own names and ports: the partner demos on demo nodes (`demo.py run` for all three use cases, `loopback_test.py`, and `join_test.py` for loan, bgv and cyber). All passed. No public tunnel was opened.

## 3. What is not covered

Gate tests (1 of 87):

- `UT-AUD-01` audit export against the trace schema. The schema is the author's to supply before Phase 2. The export is a provisional format (`version: 0.4-provisional`), no payloads.

Reclassified: `UT-REL-12` (idempotent handlers) is no longer Gate for the node, by agreement of the maintainer and the spec author. The handlers belong to the application, so the test moves to the reference application and demo (GAPS A17). The parts the node owns are tested.

Other: `UT-REG-10` (successor routing, D8, test written and disabled), `UT-PRO-11` (auto-accept), `UT-ART-09` (refresh on unknown kid), `UT-REL-05`, `UT-REL-11`, `UT-AUD-04` (banner, on the checklist below), `UT-KEY-04` and `UT-TLS-01` to `03` (Phase 4).

The report lists 111 spec tests, of which 87 are Gate after that change; the rest are not Gate.

Also unproven or open:

- The console has no UI tests and is not in the gate. Section 4 is a manual check, to be clicked through once before Phase 1 starts; the author accepts it for now.
- Private keys (identity and artefact) are stored as plain PEM until C13.
- Mutual TLS was tested between two nodes on one machine, in production mode. It has not been run between machines, or through a load balancer that passes TCP through.
- The node does not compare its own registry entry with its local keys.
- Transfer ordering, circuit-breaker state, the artefact replay cache and registry refresh events are kept in memory and start empty after a restart. Ordering is not guaranteed across retries.
- In the DPDP pack, the extension packs are not built and share artefacts are not implemented.
- Nodes do not sign artefacts. The application holds the key the registry lists, and the node has no signing API.
- Not built yet: auto-accept of approved templates, routing of a retired node to its successor (decision D8), and a registry refresh on an unknown artefact `kid`.
- CSV data contracts are not checked for the basis and handle rules (the spec defines them for JSON only).
- `ChainVerifier` checks signatures, the event and receipt chains, the state path and the PCA window. It does not do JSON Schema validation, relay coverage, or the rights, sharing and lifecycle packs.
- Open with the specification: successor routing (decision D8), the REST status for each error code, and whether `ERR_DEADLINE_EXCEEDED` stays node-only.

## 4. Manual console checklist

Run against the example stack (`./stack.sh up`, then steps 01 and 02) with node A on `http://localhost:8082`. Tick each line. The API behind every page is covered by the unit tests and the example scripts; this checks what they cannot see.

### All pages
- [ ] A red test-mode banner is at the top (`web/banner.js`); it is absent when the node runs in production mode.
- [ ] The sidebar has no Consent link; the Partnerships section leads only to the registry view.
- [ ] Signed out, every page except login, init and password reset sends you to login.

Setup (`init.html`) (fresh node)
- [ ] The Node Role selector is required and says it is permanent.
- [ ] Setup without the setup token is refused with a clear message.

### Login and password reset
- [ ] Login works; a wrong password is refused; password reset sends the user to the reset page.

### Dashboard
- [ ] Shows the node role and the registry status (snapshot `seq`, environment, valid until).
- [ ] With the registry file removed or expired, the status turns red and says the node fails closed.

### Registry
- [ ] Lists nodes from the registry, read-only: no create, accept or terminate buttons.
- [ ] Refresh Registry works and updates the snapshot `seq`.
- [ ] A suspended or revoked entry shows as Inactive after a refresh, no restart.

### Data Contracts
- [ ] Profile contracts appear read-only with a Profile label and version; `Retired` shows as a status.
- [ ] New Contract is hidden on a CM node and offered on DF and DP.
- [ ] The sync wizard has a response-schema field; the inspector shows it.
- [ ] A new sync contract shows the responder secret once; reopening shows `sync_responder_auth: true` and no secret.
- [ ] Rotate responder secret shows the new secret once.

### Data Transfers
- [ ] A CM node does not show the send screen.
- [ ] The Arrivals tab lists received transfers in order.
- [ ] A failed transfer shows its attempt count and reason, and Resend puts it back to Pending.

### API Keys
- [ ] Setting a webhook URL shows its signing secret once; setting it again shows a new one.

### Audit
- [ ] The log lists events and searches by text.
- [ ] Entering a trace id and pressing Export downloads the trace file, and a `AUDIT_EXPORTED` event appears.
- [ ] The export holds no payloads and carries the node mode.

### Settings
- [ ] Node Keys: Generate transport key shows the public JWK; no private key is shown.
- [ ] Artefact keys: Generate, Rotate and Retire work; a retired key stays listed as Retired.
- [ ] In test mode, key ids default to `test-art-...`; a key id without `test-` is refused.
- [ ] Export registry keys downloads the node's public keys.

### Users
- [ ] Add, change and remove a user; role-based access still applies.

## 5. Where the rest is

Design: [../design/architecture.md](../design/architecture.md). Registry and profile: [../guides/registry-and-profile-guide.md](../guides/registry-and-profile-guide.md). Message formats: [../guides/message-formats-guide.md](../guides/message-formats-guide.md). Integration: the [synchronous](../guides/synchronous-integration-guide.md) and [asynchronous](../guides/asynchronous-integration-guide.md) guides. Security: [../guides/security-hardening-guide.md](../guides/security-hardening-guide.md). Changes: [../../CHANGELOG.md](../../CHANGELOG.md).
