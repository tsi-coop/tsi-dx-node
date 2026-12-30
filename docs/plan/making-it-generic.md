# tsi-dx-node: split into a neutral core and protocol packs

For: the tsi-dx-node team
Date: 27 December 2026
Baseline: `tsi-dx-node` at `b6fa6f5` (v0.4.0), `dpdp-interop-spec` at `b892cab` (v0.1)
Status: proposed. Written from reading the code. The node was not built or run; one check of its outbound TLS client is noted in section 2.

## 1. Goal and scope

Let one `tsi-dx-node` codebase carry more than one protocol: DPDP today, a simple demo protocol next, and possibly third-party risk management (tprm) later.

**One node runs exactly one protocol.** An organisation that needs two runs two nodes.

| Phase | Work | When |
|---|---|---|
| **0** | Partner demo (loan files first) on v0.4 behind Cloudflare tunnels, to socialise direct exchange | **First** (section 2) |
| **1** | Split the code into `core` and `pack/dpdp`, with no change in behaviour | **Build next** (sections 3 to 9) |
| 2 | Select the protocol and its version at deployment; add `pack/demo` | After phase 1 (section 10) |
| 3 | Add `pack/tprm` | Not planned now; only if a need arises (section 11) |
| mTLS | Mutual TLS between nodes, for real deployments | Separate work item; before any real data is exchanged (section 12) |

**Not in phase 1:** new settings, database changes, API or console changes, demo or tprm code, mTLS, and fixes to the defects in section 13.

**Release:** all of this work ships in `0.5.0`. The phases set the order of work, not separate releases. `pack/tprm` still waits for an agreed specification.

MUST, MUST NOT and MAY are requirements.

## 2. Phase 0: partner demo

**Aim:** TSICOOP partners each run a node on their own machine and exchange data directly. TSICOOP publishes only the list of participants. No new protocol is needed yet. The use cases are in section 2.4.

### 2.1 What blocks it today

v0.4 cannot call a peer that presents a public certificate, which is what a Cloudflare URL does. In the Docker image, `P2PClient` builds a trust store holding only the image's own development certificate. Running that class with such a keystore, a call to `https://www.cloudflare.com/` failed with `PKIX path building failed`; Java's default trust returned `200`. This is defect 5 in section 13 and MUST be fixed first: trust Java's default certificate authorities as well as the development certificate.

### 2.2 The demo on v0.4

v0.4 speaks only DPDP, so the demo borrows its roles:

- Partners work in pairs: one node is a fiduciary (DF), the other its declared processor (DP). Two DFs or two DPs cannot exchange.
- The registry also lists a placeholder CM, because every DF must name one. It need not run.
- Data messages are JSON and carry a `dpdp_ref` block with made-up values.

### 2.3 Demo kit

All of this sits outside the node.

| Piece | What it does |
|---|---|
| Compose file | Node, database, `cloudflared` and a filtering proxy, with no built-in secrets |
| Registry publisher | Run by TSICOOP. Collects each node id, public certificate and URL, and signs the snapshot with a demo-only key |
| Registry fetcher | Run by each partner. Downloads the snapshot, replaces the registry file and calls `refresh_registry` |
| Sample apps and data | Command line and screens that send and receive synthetic records (section 2.6) |

- **DEMO-001** The tunnel MUST NOT point straight at the node's port 8080, which also serves the console and client API. A proxy MUST pass only `POST` to `/api/admin/transfers` and `/api/admin/contracts` carrying `X-DX-P2P-HANDSHAKE`.
- **DEMO-002** Demo nodes MUST run in test mode, with synthetic data only.
- **DEMO-003** The demo trust root MUST NOT be used for anything else.

A quick tunnel's URL changes on every restart, and a node reads a changed registry file only when half the snapshot's validity has passed, or on `refresh_registry`. So the publisher SHOULD re-sign often with a short validity, for example every 15 minutes with 1 hour, and the fetcher SHOULD call the refresh. Named tunnels under a TSICOOP domain would give stable URLs.

**What to tell partners.** No TSICOOP server or database holds the exchanged data. Cloudflare ends the TLS connection, so it can read the traffic: signatures prove who sent a message and that it was not changed, but do not hide it. Cloudflare offers quick tunnels for testing, with no uptime guarantee.

### 2.4 Demo use cases

One demo protocol holds all use cases. Each use case is a set of contracts, so one node runs all of them and adding one needs no Java.

| Priority | Use case | Between |
|---|---|---|
| **1** | Loan files and repayment reconciliation | Bank and lending partner |
| **2** | Background verification | Employer and verifier |
| **3** | Continuous cyber assurance | Bank and vendor |

**Loan files and repayment reconciliation**

| Step | Exchange | Lane |
|---|---|---|
| 1 | Partner sends a loan file, with the borrower's PAN and phone masked | async |
| 2 | Bank sends the repayments it received | async |
| 3 | Partner asks for the outstanding balance on one loan | sync |

The sample app compares the two sets of records and reports mismatches. The node only carries them.

**Background verification**

| Step | Exchange | Lane |
|---|---|---|
| 1 | Employer sends a verification request for a candidate, with the ID number masked | async |
| 2 | Verifier returns the result | async |
| 3 | Employer asks whether that result is still current | sync |

**Continuous cyber assurance**, using a small subset of the `tprm-protocol` 0.2 draft.

| Step | Exchange | Lane |
|---|---|---|
| 1 | Vendor sends a posture heartbeat with control results, on a schedule | async |
| 2 | Vendor sends an incident signal, with the contact phone masked | async |
| 3 | Bank asks for the status of one control, such as `backup.restore_verified` | sync |

The sample app sends the schedule and flags an overdue heartbeat. The node does neither.

Every use case MUST also show a bad record being refused. At least one MUST show a partner marked `SUSPENDED` being cut off.

- **DEMO-004** Changed 30 December 2026: the guides and screens describe cyber assurance on its own terms, with no preview or tprm compatibility note. It does not implement the tprm envelope, signed records or status rules, so it is not to be presented as tprm.

**Adding a use case**

- **DEMO-020** Each use case lives in its own folder, `examples/demo/<name>/`, holding its contract schemas, synthetic data, sample responses, steps, screen labels and a short description.
- **DEMO-021** Adding a use case MUST NOT need a change to Java, the database or another use case's folder. The run-all command finds new folders by itself.
- **DEMO-022** A use case that needs a new role, call rule or message check is a new protocol, not a use case.

Later candidates: invoice and payment status, certificate check, erasure request and confirmation, insurance pre-authorisation.

### 2.5 Test scripts

Every use case is tested inside `tsi-dx-node`, under `examples/demo/`, before any partner runs it.

- **TEST-001** The scripts MUST run two nodes on one machine, with no Cloudflare tunnel and no outside service.
- **TEST-002** Each use case has its own script covering every step, including what must be refused. A script MUST exit non-zero on any failure.
- **TEST-003** One command MUST run all use cases, so that an evaluator can try every one from a fresh checkout by following one short README.
- **TEST-004** The same scenarios MUST run on v0.4 with borrowed roles and, after phase 2, on `pack/demo`.
- **TEST-005** A change to the node MUST NOT be released if these scripts fail.

They can start from `examples/scripts/` (`stack.sh`, `lib/common.sh`) and `DevRegistryTool`, which already lists one node as a fiduciary and the other as its declared processor. A tunnel test between two machines is a separate manual check.

### 2.6 Command line and screens

| | Command line | Screens |
|---|---|---|
| For | Developers | Business teams seeing the node in action |
| Does | Runs each use case and its checks, and exits non-zero on failure | Walks through a use case one step at a time, as each of the two parties |

- **DEMO-030** Both MUST read the same use case folder and use the same code to call the node, so they cannot drift apart.
- **DEMO-031** The screens MUST be generic: a new use case gets its screens from its folder, with no new UI code.
- **DEMO-032** The screens MUST use business words, such as "Send loan file", and show both parties' view: what was sent, what arrived (with masking visible), what was refused and why.
- **DEMO-033** Each step SHOULD link to the matching record in the node's web console.
- **DEMO-034** The screens are a demo app outside the node. They MUST call it only through its existing APIs.
- **DEMO-035** The screens hold the node's credentials, so they MUST listen on the local machine only and MUST NOT be reachable through the tunnel.
- **DEMO-036** One command MUST start the nodes and the screens with data ready, without the user editing any file.

The screens are not covered by the TEST requirements beyond the shared code, so walk through them before each partner session.

## 3. Backward compatibility

Phase 1 is designed to leave DPDP use of the node unchanged. This is a requirement, not yet a result: it is confirmed only when section 9 passes.

| What `dpdp-interop-spec` relies on | Kept by |
|---|---|
| Peer messages, registry, profile, error codes | COMPAT-001 to 004 |
| Admin and client APIs, used by the demo scripts | COMPAT-005 |
| Environment variables | COMPAT-006 |
| The `db/` folder, mounted into Postgres | COMPAT-007 |
| The image, run through `DX_IMAGE` | COMPAT-010 |

- **COMPAT-001** Peer messages, signatures and request bodies MUST be unchanged.
- **COMPAT-002** The registry format (`typ` `dpdp-registry+jwt`, fields and verification rules) MUST be unchanged.
- **COMPAT-003** Profile files and contract ids MUST be unchanged.
- **COMPAT-004** Error codes, both local and on the wire, and HTTP statuses MUST be unchanged.
- **COMPAT-005** Admin and client APIs MUST be unchanged.
- **COMPAT-006** Environment variable names and defaults MUST be unchanged, and no new one may be required.
- **COMPAT-007** The scripts in `db/` MUST stay directly in `db/` with unchanged effect.
- **COMPAT-008** Withdrawn 29 December 2026: carrying over an existing v0.4 node is not needed.
- **COMPAT-009** `dpdp-interop-spec` MUST NOT need any change.
- **COMPAT-010** The image MUST keep its ports and file paths, and MUST still run as `root` when a deployment asks for it.

Phases 2 and 3 MUST keep COMPAT-001 to 007 and 009 for a node running `dpdp`.

## 4. Layout and dependency rules

```
tsi-dx-node/
  core/        identity, registry checks, peer signatures, contracts, delivery,
               retry, JCS/JWS, schema validation, arrivals, audit, console
  pack/dpdp/   DPDP roles, rules and message checks
  app/         assembles core and packs into one WAR
```

- **NODE-001** `core` MUST NOT depend on any pack. Separate Maven modules enforce this.
- **NODE-002** Java in `core` MUST NOT name a protocol role, message field or protocol error code. Node-only codes such as `ERR_DEADLINE_EXCEEDED` may stay. Phase 1 exceptions: `db/*.sql` and `web/`.
- **NODE-003** A pack MUST NOT depend on another pack.
- **NODE-004** The build MUST still produce `tsi_dx_node.war`. If its path moves from `target/`, update the `Dockerfile` and build instructions in the same change.
- **NODE-005** `app` MUST wire in `pack/dpdp` explicitly. A node with no pack MUST refuse every peer call.
- **NODE-006** Packs are compiled into the image. The node MUST NOT load pack code at run time.
- **NODE-007** A library that only one protocol needs MUST be a dependency of that pack's module, not of `core`.
- **NODE-008** Tables that only one protocol needs MUST belong to that pack. They MUST NOT be shared with another pack or added to `core` tables.

## 5. Where each class goes

Paths are under `src/org/tsicoop/dxnode/` as it was before the split; the sources are now in `core/src/` and `pack/dpdp/src/`.

**Progress:** the three modules exist, and `core` reaches the protocol through `protocol/ProtocolPack`, which `app` installs (`InstallPack`). In `pack/dpdp`: the call policy, data-contract guards, message checks, the built-in service, `ChainVerifier` and `ErrorCodes`. The registry split (section 7) is done: `core` holds a node's role names as a set and passes the protocol's own fields to the pack, which supplies `typ`, the extra fields and top-level lists, and rules 7 to 10. Roles, `NodeRoles` and `Relationship` are in the pack. The old and new verifier gave identical answers, message for message, on 5,285 signed test registries (valid, broken and doubly broken).

No protocol code is left in `core`: it refuses with a neutral `protocol/Reason` and the pack gives the code, so codes and messages on the wire are unchanged. The one `ERR_` code in `core` is the node's own `ERR_DEADLINE_EXCEEDED`. `core` has its own tests in `core/test` (104, run with no pack); the 159 that need the pack stay in `test/`. Not yet covered by `core`'s own tests: the registry verifier, signatures and claims, which are still tested only with the DPDP pack. Phase 1 is complete (29 December 2026): the check of an existing v0.4 database and a v0.4 peer was dropped as not needed.

| Today | Destination | Note |
|---|---|---|
| `framework/`, `delivery/`, `inbound/` | core | Remove the protocol references in section 6 |
| `api/admin/`, `api/client/` | core | `DataContract`, `RegisterAdmin` and `Node` call the pack instead of `NodeRoles` and the guards |
| `artefact/Jcs`, `Jws`, `Jwk`, `KeyResolver`, `ArtefactException`, `ArtefactKeyStore`, `ArtefactKeyDb`, `ClaimsValidator` | core | Generic signing, keys and claim checks |
| `artefact/ChainVerifier` | pack/dpdp | DPDP record types |
| `envelope/Envelope`, `DataLeg`, `ProtocolChecks` | pack/dpdp | |
| `envelope/EnvelopeException` | core | Becomes the pack's "message refused" exception, carrying the code |
| `role/RolePolicy`, `NodeRoles`, `ContractCreateGuard`, `InvitationAcceptGuard`, `NoPiiGuard` | pack/dpdp | |
| `role/SendGuard`, `ReceiveGuard` | core | Registry and routability checks stay; "may call" comes from the pack |
| `role/RoleException` | core | A neutral refusal, carrying the pack's code |
| `protocol/ErrorCodes` | pack/dpdp | See section 6 |
| `registry/RegistryClient`, `RegistrySnapshot`, sources, `RegistryException` | core | Move `cmByCmId` to the pack |
| `registry/RegistryNode` | core | See section 7 |
| `registry/SnapshotVerifier` | split | See section 7 |
| `profile/ProfilePack`, `ProfileSet`, `ProfileReconciler`, `ReconcilePlan`, `ContractIds`, `ContractStore`, `SystemContracts`, `Service`, `ProfileException` | core | Roles become strings |
| `profile/Relationship` | pack/dpdp | `core` sees a rule interface |
| `runtime/` | core | `RuntimeStarter` and `NodeRuntime` take the role as a string from the pack |

`ProfilePack` (a JSON service profile) is not the same thing as a protocol pack (a Java module). Keep the two names distinct.

## 6. Protocol logic now inside shared code

These need a change, not only a move.

| Where | Today | Change |
|---|---|---|
| `framework/TransferEngine` `validateInbound`, `applyGovernance`, `validateResponse` | Calls `ProtocolChecks` | Call the pack's message checks, passing the authenticated sender |
| `framework/TransferEngine` `isDataLeg`, `nestedProperties` | Looks for `dpdp_ref` and `payload` | Ask the pack where the business fields are, in the message and in the schema |
| `profile/Service.builtinArtefacts` | Defines the `DPDP-ARTEFACTS` service | The pack lists its built-in services |
| `profile/ProfileReconciler` | Uses the role enum and the built-in service | Use pack role names, rules and built-in services |
| `profile/ProfilePack` | Parses `Role` and `Relationship`; fixes the `ordering` and `idempotency_key` values | The pack supplies roles, rules and idempotency keys |
| `registry/`, `role/` exceptions | Carry codes such as `ERR_UNKNOWN_CM` | `core` uses neutral reasons; the pack maps them to the same code strings as today |
| `artefact/ArtefactException` (used by `Jwk` and others), `framework/InvalidReplyException` | Carry codes such as `ERR_INVALID_JWS_SIGNATURE`, `ERR_REPLAY_DETECTED`, `ERR_INVALID_REQUEST` | Same: neutral reasons in `core`, mapped by the pack |
| `runtime/Gates` | Calls the guards with role types | Call through the pack |
| `api/admin/RegisterAdmin`, `Node` | `NodeRoles.parse` | The pack validates the role name |

This table comes from searches for class names and DPDP terms. It may be incomplete; NODE-001 and NODE-002 are the test.

## 7. Registry split

- **NODE-030** `core` verifies what any protocol needs: signature against the pinned trust root, `typ` (supplied by the pack), validity of at most 24 hours, increasing `seq`, environment, test-key prefix, unique `node_id`, and the common node fields: `node_id`, `fqdn`, `status`, `transport_public_key`, `artefact_jwks`, `profile_versions`, `jwks_uri`.
- **NODE-031** The pack declares and verifies the other fields, including the role field. For DPDP these are `role`, `cm_id`, `domain`, `intermediary_cm_id`, `declared_processors`, `successor_cm_id` and the top-level `entries` list.
- **NODE-032** Unknown fields MUST still be refused. A snapshot that fails any core or pack rule MUST be refused as a whole.
- **NODE-033** `RegistryNode` holds a **set** of role names and the pack fields as read-only data. The pack reads them through its own typed view. The DPDP pack reads its single `role` string as a set of exactly one. tprm lists several roles per organisation and states one in each message.

## 8. The pack interface

One Java interface in `core`, implemented once per pack. Method names are the team's choice; it MUST cover:

| Area | The pack supplies |
|---|---|
| Identity | Protocol id (`dpdp`) and, from phase 2, the versions it supports |
| Roles | Valid role names and the parsing of the configured role |
| Registry | `typ`, extra fields and their rules |
| Call policy | Whether caller may call callee, and the refusal code |
| Contracts | Who may create and accept which contracts; schema restrictions (today's no-PII rule for a CM) |
| Profiles | Relationship rules, idempotency keys, built-in services |
| Messages | Request and reply checks, given the authenticated sender's registry entry and the contract; where business fields sit |
| Errors | Mapping from core's neutral reasons to protocol codes |

- **NODE-010** The interface MUST NOT let a pack switch off a core signature, registry or replay check.

## 9. Testing and acceptance

**Before changing code**, run all three on the baseline and save the results. Done for v0.4.0: see [baseline-0.4.0.md](baseline-0.4.0.md).

```bash
# 1. Node tests. Without the property's folder, the shared vector tests are skipped, not failed.
mvn test -Dconformance.dir=../dpdp-interop-spec/conformance

# 2. Example scripts
examples/scripts/run-all.sh

# 3. Four-node DPDP demo, against an image built from the code under test
mvn -q clean package -DskipTests && docker build -t tsi-dx-node:under-test .
cd ../dpdp-interop-spec/reference
DX_NODE_REPO=<path to tsi-dx-node> DX_IMAGE=tsi-dx-node:under-test ./run-demo.sh
```

The demo defaults to the image `tsi-dx-node:v0.4-sync`. Without `DX_IMAGE` it tests the old code and passes. Check in the same way which image the example scripts use.

The same checks on v0.5 before phase 1: [checks-0.5.0.md](checks-0.5.0.md). Phase 1 compares against these.

Phase 1 is accepted when:

1. All three give the same results as the baseline.
2. Test imports and packages may change; assertions do not.
3. `core` builds and its own tests pass with no pack on the classpath.
4. A search of `core` Java finds no DPDP role, field or error code.
5. `dpdp-interop-spec` is unmodified.

The demo and example scripts do not cover every rule, and the specification's simulator and vectors run without the node. Where moved code has no test, add one on the baseline first.

## 10. Phase 2: protocol selection and the demo pack

**Progress (30 December 2026):** built. `pack/demo`, `TSI_DX_NODE_PROTOCOL` and its version setting, `db/10_protocol.sql`, console roles from the pack, and the demo kit on the demo protocol. A node is checked against its stored protocol at start; if the database cannot be reached then, the check runs before the runtime starts and peer calls are refused until it passes.

- **NODE-020** `TSI_DX_NODE_PROTOCOL` names the pack. Unset means `demo` (changed 30 December 2026; it was `dpdp`).
- **NODE-021** The choice is stored at first setup and MUST NOT change. The database enforces this, and the node refuses to start if the setting disagrees.
- **NODE-022** `node_role` widens from `VARCHAR(2)` with a `CM/DF/DP` check to text validated by the pack. It is empty when a protocol takes roles from the registry.
- **NODE-023** Withdrawn 29 December 2026: carrying over an existing 0.4 database is not needed.
- **NODE-024** Two nodes MUST NOT share a database, node id or identity key.
- **NODE-025** `TSI_DX_NODE_PROTOCOL_VERSION` states the wire version the instance runs. It is read at each boot and is not locked. It MAY list two versions during a migration. Unset means the pack's default, which for `dpdp` is `1.0` (the version of draft v0.1).
- **NODE-026** A node release MUST contain the current and, once there is one, the previous major version of each pack.
- **NODE-027** The node MUST refuse to start if the pack does not contain the stated version.
- **NODE-028** Withdrawn 29 December 2026: nodes on the new version start on a fresh database.
- Console role choices and labels come from the pack.

### 10.1 `pack/demo`

The demo pack is the second pack that proves the split works, and it replaces the borrowed DPDP roles of phase 0.

| Item | Demo protocol |
|---|---|
| Roles | One: `PARTNER` |
| Call policy | Any registered, active partner may call any other |
| Contracts | Receiver-authored, by invitation, with plain JSON Schema |
| Message checks | None beyond the contract's schema |
| Use cases | Those in section 2.4 |

- **DEMO-010** The demo pack keeps every core signature, registry, contract and replay check.
- **DEMO-011** A demo node and a DPDP node MUST NOT accept each other's registry.

Decided 30 December 2026: loan approvals, background verification and cyber assurance all move to `pack/demo`, and none uses the DPDP pack. This replaces the 29 December decision to remove cyber assurance. See DEMO-004. `pack/tprm` is not built now; a dedicated tprm pack may follow if there is a need.

Exit test: the scripts of section 2.5 pass on demo nodes, and the DPDP demo still passes.

## 11. Phase 3: the tprm pack (not planned now, do not build)

A 0.2 draft of the specification is in `tprm-protocol`. It states that the draft differs from the node in envelope signature, replay rules, acknowledgement, transport security, audit chain and auditor access. Agree those before building.

The main new mechanism is a relationship agreed between two nodes, because vendor relationships are private and cannot be published in the registry. The pack will need to add its own peer functions and database tables.

- **NODE-040** One node proposes and the other accepts, over the signed peer channel.
- **NODE-041** One accepted agreement creates every service contract the two roles need, in both directions.
- **NODE-042** Reconcile takes registry, pack and accepted agreements, and stays repeatable.
- **NODE-043** Either party MAY end an agreement. Records are kept.
- **NODE-044** Each party's claimed role MUST be one the registry lists for it, at agreement time and on every message.
- **NODE-045** Agreement messages are accepted only from the named counterparty.
- **NODE-046** Service ids MUST be unique across a protocol's roles, and ending one agreement MUST NOT suspend a participant that another live agreement supports.

## 12. mTLS for real deployments (separate work item)

Quick tunnels are for demo and testing only. Real deployments connect node to node with mutual TLS. This work does not depend on the core and pack split, and belongs in `core`.

v0.4 has none of it: Jetty does not require a client certificate, `P2PClient` presents none, and it falls back to trusting any certificate if its TLS setup fails. `docs/design/architecture.md` lists this as planned (C13).

- **MTLS-001** In `production` mode both ends of a peer connection MUST present a certificate, and each MUST accept only one whose key the current signed registry lists for that node.
- **MTLS-002** TLS MUST run from node to node. A proxy or tunnel that ends TLS MUST NOT sit between them; a gateway that passes TCP through may.
- **MTLS-003** A registry change, including suspension or a new key, MUST take effect on new connections without a restart.
- **MTLS-004** If TLS setup fails, the node MUST refuse the connection. The trust-all fallback MUST be removed.
- **MTLS-005** Message signatures and all registry checks MUST stay. mTLS adds to them.
- **MTLS-006** The console and client API MUST NOT require a client certificate.
- **MTLS-007** A node in `production` mode MUST refuse a `trycloudflare.com` address.

Decided 30 December 2026: the certificate uses the registry's existing transport key. The registry format does not change. One key then both signs messages and secures the connection.

Also decided 30 December 2026: there is no transition setting. A node in production mode cannot exchange with a v0.4 node, as 0.5 nodes start on a fresh database anyway.

Built 30 December 2026: MTLS-001 to MTLS-007. One point differs from the acceptance test below. The HTTPS port also serves the console and client API (MTLS-006), so a peer with no certificate is refused at the request, not at connection time. A key the registry does not list, or a suspended entry, is refused at connection time.

Acceptance: two nodes exchange on both lanes; a peer with no certificate, a key the registry does not list, or a suspended entry is refused at connection time.

## 13. Defects found in v0.4 (separate work)

Fix each in its own change, apart from the refactor, so that "no behaviour change" stays checkable. **Fix 1 and 5 now:** 1 is a security hole, and 5 blocks phase 0.

| # | Defect | Priority | Suggested fix | Checked |
|---|---|---|---|---|
| 1 | `confirm_invitation` sets a participant `Active` whatever its status, so a suspended participant can reinstate itself | High: security | Accept only from status `Invited` | Read in code |
| 2 | `message_timestamp` has no time zone, so nodes in different zones refuse every transfer | High | RFC 3339 | Format reproduced in plain Java |
| 3 | A received file is stored under `file_name` alone, so a later one overwrites it | High: data loss | Store under `transfer_id` | Read in code |
| 4 | Line endings are rewritten before the signature check, so valid CR LF bodies fail | Medium | Hash the received bytes | Read in code |
| 5 | The outbound client trusts only the image's development certificate, so peers with public certificates are unreachable | High: blocks phase 0 | Add Java's default trust | Reproduced with `P2PClient` |
| 6 | Step 11 of the example scripts looks for `web/partners.html`, which v0.4 removed, so `run-all.sh` fails | Low | Check `registry.html` | Reproduced on the baseline |
| 7 | Contract `pii` rules (`MASK`, `HASH`, `TOKENIZE`) reach top-level fields only, so personal data inside a list or object travels as it is | High before real personal data; the demo is synthetic only | Apply the rules to nested fields, or refuse a contract that names one | Stated in the demo guide |

**Status:** all seven are fixed for `0.5.0`.

### 13.1 Before merging `v0.5` to `main`

Done on 29 December 2026: defect 4 (the body is read as received), defect 7 (a rule matches its field name at any depth) and the `0.5.0` entries in `CHANGELOG.md`, `README.md` and `RELEASE-NOTES.md`.

A `0.4` receiver still refuses CR LF bodies, and a `0.4` sender masks top-level fields only, which a `0.5` receiver refuses when nested data is named.

## 14. Please confirm

1. Are Maven modules acceptable? A single module with a dependency check in the build would also meet NODE-001. **Answered 29 December 2026: separate Maven modules.**
2. Should the console stay in `core` until phase 2, as assumed here?
3. Which partners take the bank and lending partner roles in the first session?
4. Is `1.0` the right default protocol version for `dpdp` (NODE-025)?
5. What is the effort estimate for phases 0 and 1? None has been made.
