# DX Node v0.4: Phase 0 spike answers

Date: 27 Nov 2026. Branch `v0.4`, baseline `fd5ceb6` (v0.3.0). Read-only: no code was changed or run. Line numbers are from this commit. S8 is not done (needs two running nodes; see the end).

## Summary

| # | Answer in one line | Fatal? |
|---|---|---|
| S1 | Console API only. The Client API has no arrival call or listing. | No (sizes C5) |
| S2 | Yes, mechanically. But every hop restarts its own timeout; there is no shared budget. | No (confirms C9) |
| S3 | A JWS **string value** survives. The JSON around it is re-serialised, so key order and whitespace do not survive. Extra fields are blocked only if the contract schema says so. | **No**, with one rule (below) |
| S4 | RSA only today. Keys are plain PEM in `node_certificates`. JDK target is 15, so Ed25519 is available natively. | No |
| S5 | `CefEvents` can be generalised. Its helpers are reusable; `sync()` is hard-wired to CEF and to the `partners` table. | No |
| S6 | `Failed` is terminal. No resend call exists. Final failure writes only a status and message, no audit event. | No (sizes C6) |
| S7 | Contract ids are free UUIDs, so derived ids work. Terms are **not** frozen: contracts can be updated. | No (C3 adds a freeze) |
| S8 | Not measured. | - |

**No fatal mismatch in S1, S3, S5.** Phase 1 can proceed once the S3 rule is accepted.

## S1. How an application gets an async arrival

- **Client API** (`api/client/DX.java:44-66`) has six functions: `list_contracts`, `get_contract_inspector`, `initiate_transfer`, `get_transfer_status`, `view_forensic_payload`, `execute_sync_request`. None lists or collects arrivals, and nothing pushes.
- `get_transfer_status` and `view_forensic_payload` (`DX.java` around 284, 307) work on a transfer id the app already knows, filtered by `app_contracts`.
- **Console API** is the only place arrivals can be listed: `list_transfers` and `get_transfer_payload` in `api/admin/DXManager.java:44,74`. These are protected by the admin session, not the app's API key.
- An arrival is written by `receive_transfer_stream` (`DXManager.java:54`, insert at about 338): file saved under `storage_active_path`, row in `data_transfers` with `status='Received'`. No notification is raised.
- **Answer:** console API (`list_transfers`) only. C5 needs a new Client API `collect` and acknowledge, a cursor, and a webhook. The `Received` row is the natural source.

## S2. Nested sync call from a responder

- On receive, `SyncEngine.receiveSyncRequest` (`SyncEngine.java:195`) forwards the request to the contract's `sync_responder_url` with `timeout(timeoutMs)`, where `timeoutMs` is the contract's `sync_timeout_ms` or the default 10 000 ms (`SyncEngine.java:35`).
- The responder is an ordinary HTTP service, so it can call its own node's Client API `execute_sync_request` (`DX.java:65`) with its own app key. Nothing in the code prevents it.
- **No shared budget.** The nested call starts a fresh timeout (its own contract's `sync_timeout_ms`, default 10 s). The outer caller's client timeout is set only from the outer contract. A nested chain can run longer than the outer deadline: the outer times out while the inner keeps running.
- The forward to the responder carries **no authentication** (`SyncEngine.java` around 237-247; headers are only `Content-Type`). This confirms C10.
- **Answer:** yes it can; applicable timeout is per contract (default 10 s), unrelated to the caller's. C9 must add a deadline carried in the node wire body and clamp each nested timeout to the remaining budget.

## S3. Do the governance layers touch JWS strings or unknown fields?

What the code does (`framework/TransferEngine.java`):

- **Async** (`applyGovernance`, line 512): JSON goes through `processJsonGovernance`: validate against the contract schema (JSON Schema draft 7, `networknt`), then parse with json-simple, apply `pii_anonymization` rules to **only the fields named in the contract**, and write it back with `payload.toJSONString()`.
- **Sync request**: same `applyGovernance` on the sender; on the receiver `validateInbound` (line 425, validate only, no transform). **Sync response**: `applyPiiOnly` (line 521): PII transform only, **no schema validation** (`SyncEngine.java:282-284`).
- **Findings:**
  1. A compact JWS in a field that is not a PII field is **a string that passes through unchanged**. It contains only base64url characters and `.`, which json-simple does not alter. The receiver parses the same string.
  2. The **surrounding JSON is not byte-preserved**. json-simple `JSONObject` is a `HashMap`, so key order changes, whitespace is removed, `/` is escaped, and numbers are re-rendered. Nothing may therefore sign or hash the DPDP envelope's JSON bytes. The JWS signs its own payload; the node signs the body bytes as sent (`PeerAuth`), which is correct because the signature is added after governance.
  3. **Unknown fields**: the node adds no restriction. They are rejected only if the contract schema has `additionalProperties: false`. The profile's request and response schemas (supplied by the spec author) decide this.
  4. **PII rules touch only declared field names**, so they must never name `artefacts`. For a CM, the no-PII guard (C2) is new code, not today's L2.
  5. **Responses are not schema-validated at all today**, so C7 is a real gap, not a tweak.
- **Pass condition ("compact JWS in `artefacts[]` reaches the receiver byte-identical"):** met for the string value. It is **not** met for the JSON bytes. This is what UT-ART-11 should assert: string-equal after parse, not byte-equal for the message.
- **Rule to accept for Phase 1:** `artefacts[]` is an array of strings in the profile schema; no PII rule names it; JWS validity is checked by the artefact layer (C4), not by L1/L2; no component may re-sign or hash the envelope's JSON text. Not fatal.

## S4. Keys

- **Generated types:** RSA only. `PKIUtil` uses `KeyPairGenerator.getInstance("RSA","BC")` and `SHA256withRSA` at lines 51, 57, 238, 253.
- **Verified types:** `PeerAuth` signs and verifies SHA256withRSA, or SHA256withECDSA for EC keys (`PeerAuth.java:93,141,171`). So an EC P-256 transport key would work in `PeerAuth` unchanged, once generated.
- **Storage:** the private key is stored as **plain PEM** in `node_certificates.private_key_pem` (`db/01_init.sql:31-41`), loaded by `PeerAuth.loadLocalIdentity` (line 209). Partner public keys are PEM in `partners.public_key_pem`. `KmsService` is AWS KMS for a master AES key, not used for identity keys.
- **JDK:** `pom.xml:17-18` sets source and target 15; runtime here is JDK 17. Ed25519 and EdDSA are available in the JDK from 15. BouncyCastle (`bcprov`, `bcpkix`) is also a dependency.
- **Missing:** EC P-256 generation, JWK export, an artefact key store, sign-by-key-id, JWS and JCS code.
- **Answer:** RSA generated and ECDSA verifiable today; keys plain PEM in `node_certificates`. EC P-256, Ed25519 and ES256 can be built on the JDK and BouncyCastle already present. Raising the compiler target is not required.

## S5. System contract mechanism and extension point

- `CefEvents` (`framework/CefEvents.java`) gives: `contractIdFor(nodeId)` (line 33), `sync()` (line 94), `syncIfCef` (132), `upsertContract` (149), `upsertParticipant` (166), `suspendParticipant` (177). `sync()` reads `partners` for Active and inactive nodes, upserts this node's own contract and local copies of each active partner's contract, and marks participants. It is idempotent and called lazily (contract list, app create, transfer send or receive).
- `contractIdFor` uses `UUID.nameUUIDFromBytes` (**v3**), name `"tsi-dx-cef-events:" + nodeId`.
- **Can the same mechanism take a profile? Yes, with changes.** `upsertContract`, `upsertParticipant` and `suspendParticipant` are reusable. What must change: the source of truth moves from `partners` to the registry snapshot; contracts are many per node (one per service), carry a schema and lane from the profile instead of the single CEF schema; ids become UUID v5; and the reconcile trigger moves from "lazy on access" to "on start and on each registry refresh".
- **Extension point:** extract an interface (own contracts for a role, partner copies, participant status) with `ProfileReconciler` as the new implementation. `CefEvents` itself is removed in C15.

## S6. Failed async transfer

- States (`db/01_init.sql:167`): `Pending`, `Processing`, `Sent`, `Received`, `Failed`, `Delivered`.
- **Retry** (`TransferEngine.java:103,245-264`): 5 attempts in total, delays 30 s, 2 min, 8 min, 32 min (about 43 min), tracked in `retry_count` and `next_retry_at`. After the last attempt, `updateStatus(tid, "Failed", reason + " (gave up after N attempts)")`.
- A non-retryable peer answer (4xx) goes straight to `Failed` ("Peer Rejected Protocol", line 216).
- **No resend call** in the console API or Client API (no `resend` or equivalent in `DXManager`, `DX`, or `web/transfers.html`).
- **Final failure** writes only `status` and `error_message` on the row (`updateStatus`, line 612). No `audit_logs` row, no separate event. So today a failure is visible only by listing transfers.
- **Answer:** `Failed` is terminal; no resend. C6 needs a resend action, per-contract attempts and schedule, and a stored failure event with attempt count.

## S7. Contract schema, versioned ids, frozen terms

- `data_contracts` (`db/01_init.sql:94-112`, plus later migrations): `contract_id UUID` (default random, any UUID accepted), `name`, `version VARCHAR(50)`, `schema_definition JSONB`, `metadata JSONB`, `status`. `CefEvents` already inserts a derived UUID, so **derived ids work**.
- `metadata` is free JSON, so profile fields (service, lane, owner role, caller roles, relationship rule, timeout, retry, idempotency key, response schema) can live there without a migration.
- **Frozen terms are not enforced.** `update_contract` and `receive_contract_update` exist (`DataContract.java:150,161`), so schema and metadata can change in place. C3 must mark profile contracts immutable (reject update and invitation changes) and create new contracts for a new profile version.
- **No response-schema field** exists on sync contracts (confirms C7).
- **Answer:** yes for versioned and derived ids; frozen-terms rule must be added.

## S8. Round-trip time (not done)

Needs two nodes and Postgres running. `docker` and `mvn` are installed here, and `docker-compose.p2p.yml` provides a two-node overlay. I have not started containers. To measure: bring up the overlay, run `examples/scripts/04-async-transfer.sh` and `05-sync-call.sh` with timing for about 20 runs each, and report p50 and p95. Say if you want me to run it.

## Consequences for the plan

1. **S3:** UT-ART-11 asserts string equality after parse, not byte equality of the JSON. Add the Phase 1 rule above. Nothing signs envelope JSON text.
2. **S4:** JDK 15 is enough; no compiler change. EC P-256 works in `PeerAuth` as is.
3. **S5:** C3 is an extension, not a rewrite; size remains medium.
4. **S6:** C6 also needs a stored failure event (new), not only a resend call.
5. **S7:** C3 adds a freeze flag on profile contracts and blocks `update_contract` for them.
6. **S2:** `SyncEngine` forwards with no responder auth (C10) and no shared budget (C9).
