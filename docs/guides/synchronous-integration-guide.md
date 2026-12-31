# Synchronous Integration Guide

For: developers who need an answer from a partner while something waits, and developers who build the service that answers.

You will learn: how to set up a sync contract, make a call, build the answering service, and read the errors.

Start with the [quick start](#quick-start-make-your-first-call). The sections after it are the full reference.

## What "sync" means

Your application asks its own node a question. The node checks and masks it, signs it and sends it to the partner's node. That node passes it to an internal service, the responder, and brings the answer back in the same call.

Use sync for small questions that block something: an eligibility check, an identity check, a decision. A call is limited by a timeout, 10 seconds by default. If the answer cannot come in that time, use the [async lane](asynchronous-integration-guide.md).

Sync here means one request and one reply. It is not streaming, pub/sub or webhook push.

The Client API is the same with either protocol pack. The examples use the DPDP pack's message and error codes. On a [demo](../../examples/demo/README.md) node, `request_payload` is your record itself, with no `dpdp_ref` or `payload`.

## Quick start: make your first call

You need the two local example nodes. Node A asks. Node B answers, using a mock responder.

Step 1: set up the nodes and a contract. Follow [Example scripts](../../examples/scripts/README.md#start-node-a-and-node-b) to build the image and start the nodes. Then:

```bash
cd examples/scripts
./01-node-setup.sh && ./02-identity-and-registry.sh && ./03-define-contract.sh && ./05-sync-call.sh
```

> Checkpoint: the last script prints `response: {"result":"ok"}`.

Step 2: make a call of your own.

```bash
CONTRACT=$(cat .state/sync_contract_id)
A_KEY=$(cat .state/sync_api_key); A_SECRET=$(cat .state/sync_api_secret)

curl -s -X POST http://localhost:8082/api/client/dx \
  -H "Content-Type: application/json" -H "X-API-Key: $A_KEY" -H "X-API-Secret: $A_SECRET" \
  -d "{\"_func\":\"execute_sync_request\",\"contract_id\":\"$CONTRACT\",
       \"request_payload\":$(cat payloads/sync-sample.json),\"idempotency_key\":\"order-1\"}"
```

> Checkpoint: the reply has `"success":true` and `"response_payload":{"result":"ok"}`.

Step 3: run the same command again.

> Checkpoint: the reply now has `"idempotent_replay":true`. The node gave you the recorded answer and did not ask the partner again.

Step 4: send a bad request. It leaves out the fields the contract asks for.

```bash
curl -s -X POST http://localhost:8082/api/client/dx \
  -H "Content-Type: application/json" -H "X-API-Key: $A_KEY" -H "X-API-Secret: $A_SECRET" \
  -d "{\"_func\":\"execute_sync_request\",\"contract_id\":\"$CONTRACT\",\"request_payload\":{\"customer_id\":\"C-001\"}}"
```

> Checkpoint: the request is refused with `400`. It never left your node.

## 1. Set up a sync contract

The node that hosts the service writes the contract. In the console: Data Contracts → New Contract → Interaction Type: Sync.

| Field | Meaning |
|---|---|
| `interaction_type` | `sync`. The default is `async` |
| `schema_definition` | JSON Schema (draft-07) that the request must match |
| `metadata.governance_rules.pii_anonymization` | Masking rules, for the request and the reply. A field is matched by name at any depth |
| `metadata.sync_responder_url` | Where your node sends the request. Required. Never sent to callers |
| `metadata.sync_timeout_ms` | Time allowed for one call, in milliseconds. Default `10000` |
| `metadata.response_schema` | Optional JSON Schema for the reply. A reply outside it is refused with `502 ERR_INVALID_RESPONSE`. Both nodes check |

You can change the responder URL and timeout later with Edit.

Then invite the calling node. It accepts. On that node, bind the calling application to the contract under Applications, so its API key may use it.

A service that comes from a profile is created without a responder URL, because the address is yours. Set it with `set_profile_responder`. See the [Registry and Profile Guide](registry-and-profile-guide.md).

## 2. Build the responder

The responder is a service of your own. Your node sends it one `POST` with `Content-Type: application/json`. The body is the masked request.

It must:

- reply with HTTP `2xx` within the timeout;
- reply with a JSON object;
- check the signature, so that nobody else can call it.

If it replies with another status, the caller gets `502`. If it is too slow, the caller gets `504`.

### Check the signature

`create_contract` returns a responder secret, once. Your node signs every call with it, in `X-DX-Signature`. Verify it and answer `401` if it is wrong. The steps are under [Responder authentication](#responder-authentication). Keep the responder reachable only from your node as well.

### Responder authentication

The receiving node calls a sync contract's `sync_responder_url`. So that anything else that can reach that URL is refused, the node signs every forwarded call with a per-contract shared secret.

- The secret. The node generates it (32 random bytes, hex) and returns it once: in the `create_contract` reply, or, for a service from the profile, in the first `set_profile_responder` reply. It stays on the receiving node and is never sent to participants. `rotate_responder_secret` replaces it and returns the new one once. A responder still on the old secret refuses the calls, so update it at once.
- The headers. Each call carries `X-DX-Contract-Id`, `X-DX-Timestamp` (milliseconds since the epoch) and `X-DX-Signature: v1=<hex>`. The signature is `HMAC-SHA256(secret, "v1\n" + contract_id + "\n" + timestamp + "\n" + hex(SHA-256(body)))` over the exact bytes of the request body. The call also carries `X-DX-Caller-Node-Id`, the verified partner that made it, and `X-DX-Trace-Id` and `X-DX-Deadline-Ms`. These three are not covered by the signature.
- What the responder does. Recompute the signature and compare it in constant time. Check the contract id is the one it serves. Refuse with `401` if the signature is missing or wrong, or the timestamp is more than five minutes from its own clock. A captured call cannot be altered or reused for another contract. An exact replay inside the window is possible, so a responder that must prevent it should remember recent signatures.
- Reference code. `test/mock_responder.py` (`/secure?secret=...`) and `examples/scripts/09-responder-auth.sh`. Network placement still applies as a second layer.

### Headers your node adds

| Header | Meaning |
|---|---|
| `X-DX-Caller-Node-Id` | The partner that made the call, taken from its verified signature |
| `X-DX-Trace-Id` | The id of this piece of work |
| `X-DX-Deadline-Ms` | How many milliseconds you have to answer |

These three are not covered by `X-DX-Signature`. They travel only between your node and your responder.

You may return identifiers in clear. Your node masks the reply according to the contract before it leaves.

## 3. Make a call

Your application calls its own node. The node does the rest.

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
| `contract_id` | yes | An `Active` sync contract bound to your application, with your node an active participant |
| `request_payload` | yes | A JSON object. It is checked against the contract before it leaves. On a DPDP data contract it has `dpdp_ref` and `payload`, and the masking rules apply inside `payload` |
| `idempotency_key` | no | Makes a retry safe (below) |
| `trace_id` | no | Up to 64 letters, digits and `. _ : -`. Never a person's handle. If you leave it out, the node makes one and returns it |
| `deadline_ms` | no | The time you have left, 1 to 600000 milliseconds. See section 6 |

The `response_payload` you get is already masked according to the contract.

### Safe retries

A network can fail after the partner has done the work. To retry without doing it twice, send an `idempotency_key`.

- If a call with that key succeeded in the last 24 hours, you get the recorded reply, with `"idempotent_replay": true`. The partner is not called.
- The same key with a different request gets `400`.
- A failed call is not recorded as done. Retrying it runs it again.

## 4. Errors

| What happened | You get |
|---|---|
| Missing or wrong `X-API-Key` or `X-API-Secret` | `401` |
| Application not bound, contract not `Active`, or not `sync` | `403` |
| `contract_id` or `request_payload` missing | `400` |
| Request does not match the schema | `400`, `Contract Violation: ...` |
| Same `idempotency_key`, different request | `400` |
| No time budget left, or your budget cut the call short | `504`, `ERR_DEADLINE_EXCEEDED` |
| Malformed `trace_id` or `deadline_ms` | `400` |
| Circuit open for this service | `503` at once, `Circuit open for service ... on partner ...` |
| Partner unreachable, too slow, or server error | An error from your node, audited |

Between the nodes, the receiving node answers:

| Status | Reason |
|---|---|
| `400` | The request fails its schema, or carries personal data in clear |
| `401` | Bad signature |
| `403` | Repeated nonce, or not a participant |
| `502` | The responder did not reply with 2xx |
| `503` | The contract has no responder URL |
| `504` | The responder was too slow |

Your application sees these as an error from its own node.

## 5. When a partner is down

Timeout. `sync_timeout_ms` covers the call to the partner and the call to its responder.

Circuit breaker. If a service keeps failing, there is no point in waiting each time. After 5 failures in a row, your node fails calls to that service on that partner at once, with `503`. Other services and other partners are not affected. After 60 seconds one trial call is let through. If it succeeds, calls resume. If it fails, the wait starts again.

A failure here means no answer, or a `5xx`, `408` or `429`. A refusal (`4xx`) or a bad reply shows the service is up, so it does not count. Any answer resets the count. The breaker is held in memory. The Transfer Logs → Sync tab shows it and has a Reset button.

No automatic retry. Your application decides whether to retry. Use `idempotency_key`.

## 5a. One trace and one time budget across calls

Sometimes your responder calls another node to answer. Two fields keep this as one piece of work.

| Field | What it does |
|---|---|
| `trace_id` | Every node writes it on its audit records, on both sides. `initiate_transfer` takes it too |
| `deadline_ms` | The time left. The call's timeout is the smaller of this and the contract's |

## 6. Pass the budget on

Your responder has `X-DX-Deadline-Ms` to answer. If it makes a nested call through its own node, pass on:

- `trace_id`: the value of `X-DX-Trace-Id`;
- `deadline_ms`: the value of `X-DX-Deadline-Ms`, less the time you have used, less a few hundred milliseconds to send your own reply.

The node cannot know that your nested call belongs to the first one. So you must pass these on. Then a slow chain cannot run past the first caller's deadline.

The budget travels as milliseconds remaining, not as a clock time, because nodes do not share a clock. The receiving node gives its responder what is left, less 100 ms. If almost nothing is left, nothing is sent. A call cut short by the caller's budget does not count against the circuit breaker.

Both values travel in the node's own request body, covered by the peer signature. They are never in the protocol's message or a `DPDP-*` header.

In the console, Transfer Logs → Sync has a Trace column. Click an id to see only that trace.

## 7. Audit trail

Both nodes write one record for each call: the contract, idempotency key, request, reply, sender, receiver, duration, status (`SUCCESS`, `TIMEOUT` or `ERROR`), error detail and time.

The request and reply are stored after masking. The log never holds the personal data the contract hides. View it under Transfer Logs → Sync. The dashboard counts the last 24 hours.

How the lane works inside is in [Architecture §7](../design/architecture.md#7-synchronous-lane). For a walk-through by hand, see the [Local Testing Guide](local-testing-guide.md) §11.
