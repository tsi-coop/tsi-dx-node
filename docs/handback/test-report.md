# Unit test report

Generated from `mvn test` (surefire) joined with the spec's `DX-NODE-UNIT-TESTS.md`. 111 spec tests: **99 PASS, 0 FAIL, 12 NOT-COVERED-YET.** Total JUnit methods run: 233.

Gate tests: 88; not covered: 2 (UT-REL-12, UT-AUD-01).

| Id | Test | Tier | Result | Note |
|---|---|---|---|---|
| UT-REG-01 | Valid snapshot accepted | Gate | PASS |  |
| UT-REG-02 | Bad signature refused | Gate | PASS |  |
| UT-REG-03 | Wrong signer refused | Gate | PASS |  |
| UT-REG-04 | Expired snapshot, no replacement | Gate | PASS |  |
| UT-REG-05 | Last good snapshot kept until `valid_until` | Gate | PASS |  |
| UT-REG-06 | Out-of-order sequence | Gate | PASS |  |
| UT-REG-07 | Suspended entry blocks next call | Gate | PASS |  |
| UT-REG-08 | Revoked entry blocks | Gate | PASS |  |
| UT-REG-09 | Absent node refused | Gate | PASS |  |
| UT-REG-10 | Retired CM routes to successor | Not Gate | NOT-COVERED-YET | address-level successor routing is deferred (spec decision D8); the test is written and @Disabled |
| UT-REG-11 | Malformed snapshot | Gate | PASS |  |
| UT-REG-12 | Required entry fields |  | PASS |  |
| UT-REG-13 | Registry unreachable |  | PASS |  |
| UT-REG-14 | Static file source | Gate | PASS |  |
| UT-REG-15 | No single-operator assumption |  | PASS |  |
| UT-REG-16 | Production node refuses a test snapshot | Gate | PASS |  |
| UT-REG-17 | Duplicate `node_id` | Gate | PASS |  |
| UT-REG-18 | Role-specific fields | Gate | PASS |  |
| UT-REG-19 | References resolve | Gate | PASS |  |
| UT-REG-20 | Successor and `jwks_uri` rules | Gate | PASS |  |
| UT-REG-21 | `entries[]` matches `nodes[]` | Gate | PASS |  |
| UT-REG-22 | Validity cap | Gate | PASS |  |
| UT-REG-23 | Equal `seq` | Gate | PASS |  |
| UT-REG-24 | `iat` in the future | Gate | PASS |  |
| UT-REG-25 | `RETIRING` served normally | Gate | PASS |  |
| UT-ROL-01 | Role mandatory at init | Gate | PASS |  |
| UT-ROL-02 | Role immutable | Gate | PASS |  |
| UT-ROL-03 | Registry role wins | Gate | PASS |  |
| UT-ROL-04 | CM creates a data contract | Gate | PASS |  |
| UT-ROL-05 | CM accepts a data-contract invitation | Gate | PASS |  |
| UT-ROL-06 | A fiduciary sends only to its own `intermediary_cm_id` | Gate | PASS |  |
| UT-ROL-07 | Processor sends to a CM | Gate | PASS |  |
| UT-ROL-08 | Receiver-side check | Gate | PASS |  |
| UT-ROL-09 | Allowed paths still work | Gate | PASS |  |
| UT-ROL-10 | Fiduciary to fiduciary without a live share artefact |  | PASS |  |
| UT-ROL-11 | CM no-PII guard on create and receive | Gate | PASS |  |
| UT-ROL-12 | Each enforcement point tested alone |  | PASS |  |
| UT-ROL-13 | Admin roles unaffected |  | PASS |  |
| UT-PRO-01 | Profile parse | Gate | PASS |  |
| UT-PRO-02 | Contract id is deterministic | Gate | PASS |  |
| UT-PRO-03 | Own contracts created from the pack | Gate | PASS |  |
| UT-PRO-04 | Partner marked Active by rule | Gate | PASS |  |
| UT-PRO-05 | Read-only copies of partner services | Gate | PASS |  |
| UT-PRO-06 | Suspended entry suspends participation at once | Gate | PASS |  |
| UT-PRO-07 | Adding a CM entry creates channels | Gate | PASS |  |
| UT-PRO-08 | Terms frozen across versions |  | PASS |  |
| UT-PRO-09 | Reconcile is idempotent | Gate | PASS |  |
| UT-PRO-10 | Data contracts are not profile-derived | Gate | PASS |  |
| UT-PRO-11 | Auto-accept only for an approved template |  | NOT-COVERED-YET | auto-accept of an approved template is not built; waits for the author's first profile |
| UT-ART-01 | JCS (RFC 8785) | Gate | PASS |  |
| UT-ART-02 | Sign and verify EdDSA | Gate | PASS |  |
| UT-ART-03 | Sign and verify ES256 | Gate | PASS |  |
| UT-ART-04 | RS256 and `alg: none` refused | Gate | PASS |  |
| UT-ART-05 | Sign by key reference | Gate | PASS |  |
| UT-ART-06 | Timing claims | Gate | PASS |  |
| UT-ART-07 | `jti` replay | Gate | PASS |  |
| UT-ART-08 | Key rotation |  | PASS |  |
| UT-ART-09 | Unknown `kid` |  | NOT-COVERED-YET | not built: an artefact signature check does not yet trigger a registry refresh on an unknown kid (an unknown kid is refused, JwsTest) |
| UT-ART-10 | Chain and receipt verification | Gate | PASS | `artefact/ChainVerifier`: event chain, state path, receipt chain, signatures |
| UT-ART-11 | Artefact passes the governance layers unchanged | Gate | PASS |  |
| UT-ART-12 | Shared vectors from the spec repo | Gate | PASS | narrowed by the spec author to the artefact layer: 22 of 25 valid bundles (the 3 fiduciary-issued ones are out of scope) and the 22 invalid vectors expecting SIG, PCA, EVT, STA or RCP ids; needs the spec checkout (-Dconformance.dir); the explicit file list is still to be agreed |
| UT-INB-01 | `collect` returns arrivals in order with a cursor | Gate | PASS |  |
| UT-INB-02 | Unacknowledged arrival is redelivered | Gate | PASS |  |
| UT-INB-03 | Webhook success | Gate | PASS |  |
| UT-INB-04 | Webhook failure | Gate | PASS |  |
| UT-INB-05 | Duplicate arrival | Gate | PASS |  |
| UT-RSP-01 | Reply matches the response schema | Gate | PASS |  |
| UT-RSP-02 | Reply outside the schema | Gate | PASS |  |
| UT-RSP-03 | Signed artefact in a reply |  | PASS |  |
| UT-REL-01 | Retry follows configured attempts and schedule | Gate | PASS |  |
| UT-REL-02 | Default retry unchanged when unconfigured | Gate | PASS |  |
| UT-REL-03 | Final failure is a stored event | Gate | PASS |  |
| UT-REL-04 | Resend of a Failed item | Gate | PASS |  |
| UT-REL-05 | Ordering per contract and receiver |  | NOT-COVERED-YET | per-process ordering only (known limit); no cross-retry ordering test |
| UT-REL-06 | Breaker per (partner, service) | Gate | PASS |  |
| UT-REL-07 | Breaker half-open and reset |  | PASS |  |
| UT-REL-08 | Deadline propagation | Gate | PASS |  |
| UT-REL-09 | Trace id propagation | Gate | PASS |  |
| UT-REL-10 | Responder-hop authentication | Gate | PASS |  |
| UT-REL-11 | Receiver-side idempotency (sync) |  | NOT-COVERED-YET | the node records and replays a completed sync call by idempotency key (checked live) but there is no unit test yet |
| UT-REL-12 | Handlers idempotent by business id | Gate | NOT-COVERED-YET | the spec author proposes dropping the Gate flag for the node and moving the test to the reference application (GAPS A17); needs the maintainer's approval. Until then: only the parts the node owns are tested (a transfer stored twice is one arrival, a request id is used once, a resend twice has one effect); the application-level handlers (erasure_request_id, artefact_id) are not in the node |
| UT-KEY-01 | EC P-256 transport key generated and published | Gate | PASS |  |
| UT-KEY-02 | Artefact keys of each allowed type (EdDSA, ES256) generated and published | Gate | PASS |  |
| UT-KEY-03 | Peer message signed and verified with the EC P-256 transport key | Gate | PASS |  |
| UT-KEY-04 | Identity keys not stored as plain PEM |  | NOT-COVERED-YET | Phase 4 (C13): private keys are plain PEM until then |
| UT-AUD-01 | Audit export validates against the trace schema | Gate | NOT-COVERED-YET | depends on a spec-side deliverable that does not exist yet: the trace schema (author supplies it before Phase 2; spec gate item 1 excepts it). The export is the provisional 0.4-provisional format |
| UT-AUD-02 | Test mode: synthetic keys only | Gate | PASS |  |
| UT-AUD-03 | Test mode refuses a production-flagged registry at start | Gate | PASS |  |
| UT-AUD-04 | Test mode banner |  | NOT-COVERED-YET | the console banner is on the manual checklist (no UI tests); the export carries the node mode and is tested |
| UT-AUD-05 | Export carries no private key material | Gate | PASS |  |
| UT-AUD-06 | Production node refuses a test registry |  | PASS |  |
| UT-TLS-01 | Certificate with exactly one `urn:dpdp:cm:<cm_id>` SAN matching an `ACTIVE` entry |  | NOT-COVERED-YET | Phase 4 (C13/C14): mTLS at the connector |
| UT-TLS-02 | Zero, two or non-matching SANs |  | NOT-COVERED-YET | Phase 4 (C13/C14): mTLS at the connector |
| UT-TLS-03 | TLS older than 1.2 refused |  | NOT-COVERED-YET | Phase 4 (C13/C14): mTLS at the connector |
| UT-PRT-01 | `CEF-EVENTS` is gone | Gate | PASS |  |
| UT-PRT-02 | `DPDP-ARTEFACTS` carries the JWS unchanged | Gate | PASS |  |
| UT-PRT-03 | Data-leg subject is opaque | Gate | PASS |  |
| UT-PRT-04 | Envelope shape | Gate | PASS |  |
| UT-PRT-05 | No `DPDP-*` headers on the node binding | Gate | PASS |  |
| UT-PRT-06 | Signed scope | Gate | PASS |  |
| UT-PRT-07 | Unsigned bootstrap functions removed | Gate | PASS |  |
| UT-PRT-08 | Error mapping | Gate | PASS |  |
| UT-PRT-09 | Opaque payload checks |  | PASS |  |
| UT-PRT-10 | Scheme |  | PASS |  |
| UT-PRT-11 | Deadline and trace fields | Gate | PASS |  |
| UT-PAU-01 | Valid signature accepted | Gate | PASS |  |
| UT-PAU-02 | Tampered body, function, target or timestamp rejected | Gate | PASS |  |
| UT-PAU-03 | Clock window of plus or minus 5 minutes | Gate | PASS |  |
| UT-PAU-04 | Request id single use | Gate | PASS |  |
| UT-PAU-05 | Target must be this node | Gate | PASS |  |
| UT-PAU-06 | `sender_node_id` in the body must equal the signer | Gate | PASS |  |
