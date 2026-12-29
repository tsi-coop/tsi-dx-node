# Synchronous Integration Guide

How an application makes real-time, governed request/response calls over the sync lane, and what a service has to provide to answer them. For how the lane works internally see [Architecture §7](../design/architecture.md#7-synchronous-lane). For a hands-on walk-through on two local nodes see the [Local Testing Guide](local-testing-guide.md) §11, or run [`examples/scripts`](../../examples/scripts/README.md).

**Use sync** when something is blocked on the answer and the payload is small: an eligibility check, an identity validation, a decision. Calls are bounded by a timeout (default 10 s). If the receiving system cannot answer inside that window, use the async lane.

"Real-time" here means synchronous request/response between two nodes. It is not streaming, pub/sub or webhook push.

## 1. Set up a sync contract

On the **receiving** node (the one that hosts the service), create a contract with `interaction_type: sync`. In the UI: **Data Contracts → New Contract → Interaction Type: Sync**.

| Field | Where | Meaning |
|---|---|---|
| `interaction_type` | contract | `sync` (default is `async`) |
| `schema_definition` | contract | JSON Schema (draft-07) the request must satisfy (L1) |
| `metadata.governance_rules.pii_anonymization` | contract | Per-field L2 rules applied to the request and the response; a field is matched by name at any depth |
| `metadata.sync_responder_url` | contract, receiver only | Internal endpoint the request is forwarded to |
| `metadata.sync_timeout_ms` | contract | Per-call budget in milliseconds. Default `10000` |
| `metadata.response_schema` | contract | Optional JSON Schema for the **reply**. A reply outside it is refused with `502` and `ERR_INVALID_RESPONSE`, checked on both nodes. Sync contracts only |

The responder URL is mandatory: a sync contract without one is refused at creation. (A sync service that comes from the profile is created without one, because the address is the operator's own. Set it with `set_profile_responder`; see the Registry and Profile Guide.) You can change it later, and the timeout, with **Edit** on the contract (receiver only); the URL is never sent to callers.

Then invite the calling node(s), have them accept, and bind the calling application to the contract under **Applications** so its API key is authorised for it. `sync_responder_url` is never sent to the caller.

## 2. What the responder must do

The receiving node sends one `POST` with `Content-Type: application/json`; the body is the governed request payload. The responder must:

- return an HTTP `2xx` within `sync_timeout_ms`, and
- return a JSON **object** as the body.

Anything else is a failure: the receiving node answers `502` for a non-2xx status or `504` for no answer in time. The node signs the call so the responder can refuse anyone else (see **Responder authentication** in the README): verify `X-DX-Signature` with the contract's responder secret, which `create_contract` returns once, and answer `401` otherwise. Network placement still applies as a second layer.

**What the node tells the responder.** Three headers, set by the node on the internal hop (they are not part of the node-to-node protocol): `X-DX-Caller-Node-Id`, the node id of the partner that made the call (taken from its verified peer signature; it is not covered by `X-DX-Signature`), `X-DX-Trace-Id`, the trace id of this piece of work, and `X-DX-Deadline-Ms`, how many milliseconds the responder has to answer (the smaller of the contract's timeout and what the caller has left). If your responder makes a nested call through **its own node's Client API**, pass both on as `trace_id` and `deadline_ms`: the budget less the time you have already used **and a margin of your own to answer in** (a few hundred milliseconds), because your own answer must still get back inside the deadline you were given. The nested call then shares the budget instead of starting a fresh timeout, and every hop is recorded under the same trace id. A relay that waits, or forwards on a timeout of its own, therefore cannot run past the original caller's deadline.

The receiving node anonymises the responder's answer according to the contract before returning it, so a responder may return identifiers in clear and rely on the contract's `pii_anonymization` rules.

## 3. Make a call

Applications call their **own** node; the node handles the peer hop.

```bash
curl -s -X POST http://<node>/api/client/dx \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <api-key>" \
  -H "X-API-Secret: <api-secret>" \
  -d '{
    "_func": "execute_sync_request",
    "contract_id": "<sync-contract-uuid>",
    "request_payload": { "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_1" },
                         "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_0123456789ab" }, "purpose_code": "ELIGIBILITY" },
                         "payload": { "customer_id": "C-001", "mobile": "9876543210", "product": "loan" } },
    "idempotency_key": "order-7731"
  }'
```

```json
{ "success": true, "response_payload": { "eligible": true, "limit": 250000 }, "duration_ms": 142 }
```

| Input | Required | Notes |
|---|---|---|
| `contract_id` | yes | An **Active** `sync` contract bound to the application, with this node an Active participant |
| `trace_id` | no | A token of up to 64 letters, digits and `. _ : -` (never a person's handle). Every hop records the same id; omitted, the node makes one and returns it as `trace_id` |
| `deadline_ms` | no | What is left of your time budget in milliseconds (1 to 600000). The call's timeout is the smaller of this and the contract's. Section 6 |
| `request_payload` | yes | JSON object; for a data contract a data-leg message (`dpdp_ref` with an opaque subject token, and `payload`), validated against the contract schema before it leaves your node. PII rules apply inside `payload` |
| `idempotency_key` | no | Makes the call safe to retry (below) |

The returned `response_payload` is the governed response: PII fields are already masked per the contract.

### Idempotency

If you supply an `idempotency_key` and a call with that key already **succeeded** in the last 24 hours, the recorded response is returned with `"idempotent_replay": true` and `duration_ms: 0`, and the partner is not called again. The same key with a different request is refused with `400`. Failed calls are not recorded as done, so retrying a failure with the same key runs it again.

## 4. Errors

| Situation | Seen by caller |
|---|---|
| Missing or invalid `X-API-Key` / `X-API-Secret` | `401` |
| App not bound, contract not Active, or not `sync` | `403` |
| `contract_id` or `request_payload` missing | `400` |
| Request fails the contract schema (L1) | `400`, `Contract Violation: ...` |
| Same `idempotency_key`, different request | `400` |
| No time budget left, or the budget (not the contract's timeout) cut the call short | `504`, `ERR_DEADLINE_EXCEEDED`. With no budget left nothing is sent. Not counted against the circuit breaker |
| Malformed `trace_id` or `deadline_ms` | `400` |
| Circuit open for that service on that partner | `503`, immediately (`Circuit open for service ... on partner ...`), no network call |
| Partner unreachable, timed out, or answered with a server error | error; audited and counted toward that service's circuit breaker. A refusal (`4xx`) or a reply that breaks the contract is audited but not counted |

On the peer hop the receiving node answers `401` for a bad signature, `403` for a replayed nonce or a non-participant, `400` for a request that fails its own schema or sends PII in clear, `502` for a non-2xx responder, `503` if the contract has no `sync_responder_url`, and `504` for a responder timeout. These reach the application as an error from its own node.

## 5. Resilience

- **Timeout:** `metadata.sync_timeout_ms`, applied to the peer hop and the responder call.
- **Circuit breaker (per partner and service):** in memory on the calling node, one per (partner node, contract). After 5 consecutive failures of a service on a partner, calls to **that service** fail immediately (`503`, *Circuit open for service ... on partner ...*, with how long to wait); the partner's other services and the same service on other partners are not affected. After 60 s exactly one trial call is let through: success closes the breaker, failure opens it again for another 60 s. A failure is no answer (timeout, connection refused or reset) or a server error (`5xx`, `408`, `429`); an answer that refuses the request (`4xx`, a bad reply) means the service is up and does not count, and any answer resets the count. The Transfers screen (Sync tab) shows every breaker that has seen a failure with a **Reset** button, and the dashboard counts open circuits.
- **No automatic retry.** Retry policy belongs to the caller; use `idempotency_key` to make retries safe.

## 5a. Trace id and time budget across nested calls

Two optional fields on `execute_sync_request` (and a `trace_id` on `initiate_transfer`) let several calls count as one piece of work:

| Field | Effect |
|---|---|
| `trace_id` | Copied by every node onto its audit record, so the same id appears on every hop on **both** nodes (`sync_audit_log`, the transfer record, the arrival, the `TRANSFER_FAILED` event). Make one up (up to 64 letters, digits, `. _ : -`) or leave it out and use the one the node returns |
| `deadline_ms` | What is left of the time budget. The call's timeout is the smaller of this and the contract's `sync_timeout_ms`; the receiving node gives its responder what is left of that, less a 100 ms margin to answer in. Nothing is sent if almost nothing is left |

The budget travels as milliseconds **remaining**, not as a clock time, because nodes do not share a clock. Both fields travel in the nodes' own request body, covered by the peer signature, and never in the DPDP envelope or a `DPDP-*` header. A node cannot know that a call made by your responder belongs to the call that reached it, so propagation is explicit: your application passes the two values on.

On the console, **Transfer Logs → Sync** has a Trace column; click an id to show only that trace on the node.

## 6. Audit trail

Both nodes write one `sync_audit_log` row per call: `contract_id`, `idempotency_key`, governed `request_payload`, governed `response_payload`, `sender_node_id`, `receiver_node_id`, `duration_ms`, `status` (`SUCCESS` / `TIMEOUT` / `ERROR`), `error_detail`, `timestamp`. Payloads are stored post-anonymisation; the log never holds the raw PII the contract masks. View them under **Transfer Logs → Sync**; the dashboard shows a 24-hour counter.
