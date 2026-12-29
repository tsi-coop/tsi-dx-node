# Asynchronous Integration Guide

How an application sends data over the async (batch) lane: set up a contract, submit a package, track it, and what to do when it fails. For how the lane works internally see [Architecture §6](../design/architecture.md#6-asynchronous-lane). For a hands-on walk-through on two local nodes see the [Local Testing Guide](local-testing-guide.md) §10, or run [`examples/scripts`](../../examples/scripts/README.md).

**Use async for** loan application files, repayment schedules, reconciliations and any bulk or PII-heavy data. **Contract `interaction_type`:** `async` (the default).

## 1. Prerequisites

1. Both nodes are listed in the signed registry with roles that may call each other (see the [Registry and Profile Guide](registry-and-profile-guide.md)): partners show `Active` on both. A CM node cannot hold a data contract.
2. The **receiving** node has created a contract with `interaction_type: async`, invited your node, and your node has accepted. The contract is `Active` on both.
3. On **your** node an application exists, is bound to that contract, and has an API key and secret.

## 2. Contract fields that matter

Created on the receiving node:

| Field | Meaning |
|---|---|
| `schema_definition` | JSON Schema (draft-07) for `json`; a `fields` list of column names for `csv`. A JSON data contract carries **data-leg messages** (section 2a), so the schema describes `dpdp_ref` and `payload` |
| `metadata.format` | `json` (default) or `csv` |
| `metadata.governance_rules.pii_anonymization` | Map of field/column name → `MASK`, `HASH`, `TOKENIZE` or `NONE`. A JSON field is matched by name at any depth, inside objects and lists |
| `retention_policy_days` | Days a finished payload is kept before the purge deletes it. Omit to keep indefinitely; `0` purges at the next maintenance run |
| `metadata.retry` | Optional. How the **sending** node retries a package the receiver cannot take: `{ "attempts": 5, "schedule_seconds": [30, 120, 480, 1920] }`. See section 5a |

The receiver can change a contract's name and retention later with **Edit**. Schema and anonymisation rules can only be edited while the contract is a Draft nobody has been invited to.

### 2a. The message: `dpdp_ref` and `payload`

For a JSON data contract the file you submit is a data-leg message:

```json
{ "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_..." },
                "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_0123456789ab" },
                "purpose_code": "LOAN_PROCESSING" },
  "payload": { "applicant_id": "A-1001", "mobile": "9876543210" } }
```

`subject_ref` is the opaque subject token (scheme `CM_TOKEN` or `FID_ID`, id `sub_` plus 12 to 64 hex digits), never the person's handle. Both nodes refuse a message with a handle (`ERR_INVALID_REQUEST`), without a `dpdp_ref` (`ERR_BASIS_MISSING`), or with extra top-level fields. **Governance applies to `payload`**: the PII rules name fields inside it, and `dpdp_ref` is passed unchanged. CSV data contracts are not checked for this shape (a known limitation).

`MASK` keeps the last four characters (`****1234`), `HASH` is SHA-256 hex, `TOKENIZE` is a deterministic token. CSV contracts require the header row to match the schema's field list exactly.

## 3. Submit a package

```bash
curl -s -X POST http://<node>/api/client/dx \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <api-key>" \
  -H "X-API-Secret: <api-secret>" \
  -d '{
    "_func": "initiate_transfer",
    "contract_id": "<async-contract-uuid>",
    "file_name": "loans-2026-10-12.json",
    "file_data": "<base64 of the file>"
  }'
```

```json
{ "success": true, "transfer_id": "…", "message": "Single-package payload accepted for processing." }
```

| Rule | Detail |
|---|---|
| `file_name` | A plain file name. Path separators, `..`, `:` and control characters are refused with `400` |
| `trace_id` | Optional. A token of up to 64 letters, digits and `. _ : -`. The receiving node records the same id on its transfer and arrival, so one piece of work can be followed across nodes; omitted, the node makes one and returns it |
| `file_data` | Raw Base64 or a `data:...;base64,` URI. For `json` contracts the content must parse as JSON or the call is refused with `400` before anything is staged |
| Receiver | Taken from the contract, never from the request |
| Contract | Must be `Active`, `async`, and bound to the application; otherwise `403` |

The call returns as soon as the package is staged. Governance, sequencing and delivery happen in the background.

## 4. Client API functions

| `_func` | Purpose |
|---|---|
| `list_contracts` | Contracts this application may use |
| `get_contract_inspector` | Schema, governance rules and participants for one contract |
| `initiate_transfer` | Submit a package (above) |
| `get_transfer_status` | Status and failure reason for a `transfer_id` |
| `resend_transfer` | Send one of your **Failed** transfers again (section 5a) |
| `view_forensic_payload` | The governed payload as sent or received; the access is audit-logged |
| `collect` | The application's waiting **arrivals** (receiving side), oldest first; see section 7 |
| `acknowledge` | Mark arrivals handled, by `arrival_seq` |

Administrators can do the same in the console under **Transfer Logs → Async**, with All / Pending / Completed / Failed filters and counts (Pending includes in-flight and retrying transfers; Completed includes `Delivered` on the sender and `Received` on the receiver), where each transfer shows direction, counterparty, status and failure reason and its governed payload can be inspected.

## 5. Track it

```bash
curl -s -X POST http://<node>/api/client/dx -H "Content-Type: application/json" \
  -H "X-API-Key: <api-key>" -H "X-API-Secret: <api-secret>" \
  -d '{"_func":"get_transfer_status","transfer_id":"<transfer_id>"}'
```

| Status | Meaning | What to do |
|---|---|---|
| `Pending` | Staged, waiting for a worker, or waiting for the next retry (`error` says which attempt) | Wait |
| `Processing` | Being governed and sent | Wait |
| `Delivered` | Receiver acknowledged | Done |
| `Failed` | See `error`. A final failure is also recorded as a `TRANSFER_FAILED` audit event with the number of attempts | Fix the cause, then **resend** it (section 5a), or submit a new transfer |

### Failure reasons

| `error` starts with | Cause | Retried? |
|---|---|---|
| `Governance Error: Contract Violation ...` | Payload broke the schema | No: fix the data |
| `Peer unreachable ...` / `Peer returned HTTP 5xx` | Receiver down or failing | Yes, as the contract's retry setting says (default: five tries, waiting 30 s, 2 min, 8 min, 32 min, then `Failed`) |
| `Peer Rejected Protocol: HTTP 400 ...` | Receiver refused the payload: schema violation, or a PII field not anonymised | No |
| `Peer Rejected Protocol: HTTP 401 / 403 ...` | Signature, participant, contract state, or replay rejection | No |
| `Staged payload missing` | Staged file was removed (for example by retention) | No |

A retry never re-applies governance and never creates a duplicate on the receiver.

### 5a. Retry and resend

**Retry setting.** A contract may carry `metadata.retry` (set when the contract is created; it reaches the sender in the invitation, and a profile contract takes it from the profile):

| Field | Meaning |
|---|---|
| `attempts` | Total tries, the first included. 1 to 50. Default 5 |
| `schedule_seconds` | Seconds to wait after try 1, try 2 and so on, each 1 to 604800 (seven days). A list shorter than needed repeats its last value, so `[60, 3600]` with 12 attempts keeps trying hourly. Default 30, 120, 480, 1920 |

With no setting a transfer is tried five times over about 43 minutes, exactly as in 0.3. The setting is for outages that last hours: for example `{"attempts": 12, "schedule_seconds": [300, 3600]}`. Retries are collected by a poller that runs every 30 seconds, so a wait shorter than that is, in practice, up to the next poll. The setting cannot be edited after the contract is created.

**A final failure is never silent.** When the tries are used up, or the receiver refuses the package for good, the transfer is marked `Failed` with the reason, its `attempts` count is stored on the row, and a `TRANSFER_FAILED` event with `severity` `ERROR` and `{transfer_id, contract_id, receiver_node_id, attempts, reason, final}` is written to the audit trail (**Audit Trail**, filter *Transfer failed*).

**Resend.** `resend_transfer` (Client API, with `transfer_id`) or the **Resend** button on a failed outgoing transfer puts it back to `Pending` with a fresh set of tries, under the **same transfer id**, so a receiver that already stored it acknowledges the repeat and does not store it twice. It is refused with `409` unless the transfer is `Failed`, was sent by this node, and its staged payload is still on this node (not purged); an application can resend only transfers on contracts it is authorised for (otherwise `400`). A resend is audited as `TRANSFER_RESENT`.

## 6. Receiving: collect and acknowledge

On the **receiving** node, each application bound to the contract gets an **arrival** for every package that is stored. The application collects them through its own node and acknowledges the ones it has handled.

```bash
curl -s -X POST http://<receiver>/api/client/dx -H "Content-Type: application/json" \
  -H "X-API-Key: <api-key>" -H "X-API-Secret: <api-secret>" \
  -d '{"_func":"collect","limit":50}'
```

```json
{ "arrivals": [ { "arrival_seq": 41, "transfer_id": "…", "contract_id": "…", "contract_name": "Weekly Loan Applications",
                  "sender_node_id": "NODE-A-SOUTH", "file_name": "loans.json", "file_size_bytes": 330,
                  "received_at": "2026-11-27T10:00:01Z" } ],
  "count": 1, "next_cursor": 41 }
```

Fetch the content with `view_forensic_payload` and the `transfer_id`, then acknowledge:

```bash
-d '{"_func":"acknowledge","arrival_seqs":[41]}'     # → {"acknowledged":1}
```

| Rule | Detail |
|---|---|
| Redelivery | An arrival is returned by every `collect` until it is acknowledged, so a crash between the two loses nothing. Make handling idempotent by `transfer_id` |
| `cursor` | Pages only (pass the returned `next_cursor`); it never removes an arrival |
| `acknowledge` | By `arrival_seq` only; there is no "up to". A repeat, or an id that belongs to another application, changes nothing |
| Duplicates | The same transfer arriving twice is one arrival |
| Who gets one | Each active application bound to the contract **at the moment the transfer is stored**. An application bound later gets no earlier arrivals, so create the receiving application before the first transfer |

**Webhook (optional).** On the **API Keys** screen, **Webhook** sets a URL for an application. The node then POSTs a short notice per arrival (`event`, `arrival_seq`, `transfer_id`, `contract_id`, `sender_node_id`, `file_name`, `file_size_bytes`, `received_at`) with `X-DX-Signature: sha256=<HMAC-SHA256 of the body, keyed with the webhook secret>` and `X-DX-Delivery`. The secret is shown once when the URL is set. Answer with any 2xx. The node retries after 30 s, 2 min, 8 min, 32 min, then hourly, and marks the webhook `Failed` after 8 attempts. It is delivered **at least once**, so tolerate repeats. A webhook is only a nudge: the arrival is held for `collect` whatever happens to it, and the Transfers screen's **Arrivals** tab shows what is waiting and the webhook state.

## 7. Operating notes

- **Order.** Transfers on one contract to one receiver are sent one at a time, in order.
- **Clocks.** Keep node clocks synchronised (NTP): messages more than 5 minutes off are refused.
- **Size.** The whole package is held in memory and sent as one Base64 JSON message. Split very large datasets into several packages.
- **Storage.** Staged and received files live in the node's active storage path (`TSI_EXPORT_PATH`), which should be a persistent volume. From 0.5.0 each transfer has its own folder, `<storage path>/<transfer_id>/<file_name>`, so files with the same name do not overwrite each other. Files stored by earlier releases stay where they are and are still read.
- **Retention.** Finished payloads older than the contract's `retention_policy_days` are deleted by the hourly maintenance job and the transfer is marked `Purged`; the metadata row stays. A purged payload can no longer be inspected.
