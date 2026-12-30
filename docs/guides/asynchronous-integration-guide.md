# Asynchronous Integration Guide

For: developers who send data from their application through a DX Node.

You will learn: how to send a package, check that it arrived, collect it on the other side, and what to do when it fails.

Start with the [quick start](#quick-start-send-your-first-package). It takes about five minutes once the example stack is up. The sections after it are the full reference.

## What "async" means

You hand a file to your own node. Your node replies at once with a transfer id. It then checks, masks, signs and delivers the file in the background. You can ask for the status later.

Use async for loan files, repayment schedules, reconciliations and other large or personal data. If something is waiting for the answer right now, use the [sync lane](synchronous-integration-guide.md).

The Client API is the same with either protocol pack. The message shape, roles and `ERR_*` codes in this guide are the DPDP pack's. On a [demo](../../examples/demo/README.md) node, the file is your record itself, with no `dpdp_ref` or `payload`.

## Quick start: send your first package

You need the two local example nodes. Node A sends. Node B receives.

Step 1: set up the nodes and a contract. Follow [Example scripts](../../examples/scripts/README.md#start-node-a-and-node-b) to build the image and start the nodes. Then run the first four scripts:

```bash
cd examples/scripts
./01-node-setup.sh && ./02-identity-and-registry.sh && ./03-define-contract.sh && ./04-async-transfer.sh
```

The scripts create the contract and the API keys, and keep them in `.state/`.

> Checkpoint: the last script says the transfer was delivered.

Step 2: send a package of your own. A file travels as Base64 text.

```bash
CONTRACT=$(cat .state/async_contract_id)
A_KEY=$(cat .state/async_api_key); A_SECRET=$(cat .state/async_api_secret)

curl -s -X POST http://localhost:8082/api/client/dx \
  -H "Content-Type: application/json" -H "X-API-Key: $A_KEY" -H "X-API-Secret: $A_SECRET" \
  -d "{\"_func\":\"initiate_transfer\",\"contract_id\":\"$CONTRACT\",\"file_name\":\"first.json\",
       \"file_data\":\"$(base64 < payloads/async-sample.json | tr -d '\n')\"}"
```

> Checkpoint: the reply has `"success":true` and a `transfer_id`.

Step 3: check the status. Put your transfer id in the first line.

```bash
TID=<transfer_id>
curl -s -X POST http://localhost:8082/api/client/dx \
  -H "Content-Type: application/json" -H "X-API-Key: $A_KEY" -H "X-API-Secret: $A_SECRET" \
  -d "{\"_func\":\"get_transfer_status\",\"transfer_id\":\"$TID\"}"
```

> Checkpoint: the status is `Delivered`. If it says `Pending` or `Processing`, wait a few seconds and ask again.

Step 4: collect it on the receiving side. Node B's application asks what has arrived.

```bash
B_KEY=$(cat .state/recv_api_key); B_SECRET=$(cat .state/recv_api_secret)
curl -s -X POST http://localhost:8083/api/client/dx \
  -H "Content-Type: application/json" -H "X-API-Key: $B_KEY" -H "X-API-Secret: $B_SECRET" \
  -d '{"_func":"collect"}'
```

> Checkpoint: you see your transfer in `arrivals`, with `"file_name":"first.json"`.

That is the whole cycle: send, track, collect.

## 1. Before you start

Three things must be in place.

1. Both nodes are in the signed registry, with roles that may call each other. Each shows the other as `Active`. See the [Registry and Profile Guide](registry-and-profile-guide.md). A demo node may call any active partner. A DPDP consent manager cannot hold a data contract.
2. The receiving node has a contract with `interaction_type: async`. It has invited your node, and your node has accepted. The contract is `Active` on both.
3. Your node has an application bound to that contract, with an API key and secret.

## 2. The contract

The receiver writes the contract, because the receiver knows what it can accept.

| Field | Meaning |
|---|---|
| `schema_definition` | For `json`, a JSON Schema (draft-07). For `csv`, a `fields` list of column names |
| `metadata.format` | `json` (default) or `csv` |
| `metadata.governance_rules.pii_anonymization` | Field name → `MASK`, `HASH`, `TOKENIZE` or `NONE` |
| `retention_policy_days` | Days to keep a finished payload. Omit to keep it. `0` removes it at the next clean-up |
| `metadata.retry` | Optional. How the sending node retries. See section 5a |

The three rules that hide personal data:

- `MASK` keeps the last four characters: `****1234`.
- `HASH` replaces the value with its SHA-256, in hex.
- `TOKENIZE` replaces it with a token. The same value gives the same token.

A rule applies to every field of that name, at any depth, inside objects and lists. A CSV file's header row must match the schema's field list exactly. Put a value that holds a comma, a quote or a line break in double quotes, and write a quote inside it twice. Every row must have as many values as the header. A file that breaks these rules is refused.

The receiver can change the name and retention later with Edit. The schema and masking rules can change only while the contract is a Draft and nobody has been invited.

### 2a. The DPDP message: `dpdp_ref` and `payload`

On a DPDP node, a JSON file has two parts. `dpdp_ref` says why you may send the data. `payload` is the data.

```json
{ "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_..." },
                "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_0123456789ab" },
                "purpose_code": "LOAN_PROCESSING" },
  "payload": { "applicant_id": "A-1001", "mobile": "9876543210" } }
```

So the contract's schema describes both `dpdp_ref` and `payload`. The masking rules name fields inside `payload`. `dpdp_ref` is passed on unchanged.

Never send the person's handle. `subject_ref.id` is an opaque token: `sub_` plus 12 to 64 hex digits, with scheme `CM_TOKEN` or `FID_ID`. Both nodes refuse:

- a handle, or extra top-level fields (`ERR_INVALID_REQUEST`);
- a message with no `dpdp_ref` (`ERR_BASIS_MISSING`).

CSV files are not checked for this shape. This is a known limitation.

## 3. Send a package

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

| Input | Rule |
|---|---|
| `contract_id` | An `Active`, `async` contract bound to your application. Otherwise `403` |
| `file_name` | A plain file name. Path separators, `..`, `:` and control characters get `400` |
| `file_data` | Base64, or a `data:...;base64,` URI. For `json` contracts, content that is not JSON gets `400` |
| `trace_id` | Optional. Up to 64 letters, digits and `. _ : -`. Both nodes record it, so you can follow one piece of work. If you leave it out, the node makes one and returns it |

You do not name the receiver. The contract does.

The call returns as soon as the file is stored on your node. Checking, masking and delivery happen afterwards.

## 4. Client API functions

| `_func` | What it does |
|---|---|
| `list_contracts` | Lists the contracts your application may use |
| `get_contract_inspector` | Shows one contract's schema, masking rules and participants |
| `initiate_transfer` | Sends a package |
| `get_transfer_status` | Shows the status of a `transfer_id`, and why it failed |
| `resend_transfer` | Sends one of your Failed transfers again |
| `view_forensic_payload` | Shows the data as sent or received, after masking. Each look is audited |
| `collect` | Lists your waiting arrivals (receiving side), oldest first |
| `acknowledge` | Marks arrivals as handled |

Administrators can do the same in the console, under Transfer Logs → Async. It has All, Pending, Completed and Failed filters. Pending includes transfers being sent or retried. Completed means `Delivered` on the sender and `Received` on the receiver.

## 5. Check the status

```bash
curl -s -X POST http://<node>/api/client/dx -H "Content-Type: application/json" \
  -H "X-API-Key: <api-key>" -H "X-API-Secret: <api-secret>" \
  -d '{"_func":"get_transfer_status","transfer_id":"<transfer_id>"}'
```

| Status | Meaning | What to do |
|---|---|---|
| `Pending` | Waiting to be sent, or waiting for the next try. `error` says which try | Wait |
| `Processing` | Being checked and sent | Wait |
| `Delivered` | The receiver has it | Nothing |
| `Failed` | See `error` | Fix the cause, then resend (section 5a) or send a new transfer |

### Why a transfer fails

Some failures can fix themselves, such as a receiver that is down. The node retries those. A refusal will not change, so the node does not retry it.

| `error` starts with | Cause | Retried? |
|---|---|---|
| `Governance Error: Contract Violation ...` | Your data broke the schema | No. Fix the data |
| `Peer unreachable ...` or `Peer returned HTTP 5xx` | The receiver is down or failing | Yes |
| `Peer Rejected Protocol: HTTP 400 ...` | The receiver refused the data: wrong shape, or personal data not masked | No |
| `Peer Rejected Protocol: HTTP 401 / 403 ...` | Bad signature, not a participant, contract not active, or a replay | No |
| `Staged payload missing` | The stored file was removed, for example by retention | No |

A retry never masks the data twice, and never creates a second copy on the receiver.

### 5a. Retry and resend

By default a transfer is tried five times over about 43 minutes. It waits 30 seconds, then 2, 8 and 32 minutes.

For longer outages, set `metadata.retry` when the contract is created. For example: `{"attempts": 12, "schedule_seconds": [300, 3600]}`.

| Field | Meaning |
|---|---|
| `attempts` | Total tries, counting the first. 1 to 50. Default 5 |
| `schedule_seconds` | Wait after try 1, try 2 and so on. Each is 1 to 604800 (seven days). The last value repeats. Default 30, 120, 480, 1920 |

The setting reaches the sender with the invitation. A profile contract takes it from the profile. You cannot change it later. The node looks for due retries every 30 seconds, so a shorter wait in practice lasts until the next look.

A final failure is never silent. The transfer is marked `Failed` with the reason and the number of attempts. A `TRANSFER_FAILED` event is written to the audit trail. In the console, see Audit Trail, filter *Transfer failed*. The event records `transfer_id`, `contract_id`, `receiver_node_id`, `attempts`, `reason` and `final`, with severity `ERROR`.

Resend a failed transfer with `resend_transfer` or the Resend button. It goes back to `Pending` with a fresh set of tries, under the same transfer id. A receiver that already has it will not store it twice. A resend is audited as `TRANSFER_RESENT`.

A resend gets `409` unless the transfer is `Failed`, was sent by this node, and its file is still here. An application can resend only transfers on its own contracts (otherwise `400`).

## 6. Receive: collect and acknowledge

Your node does not push data into your application. It holds an arrival for each package, and your application asks for them. So nothing is lost if your application is down.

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

Fetch the content with `view_forensic_payload` and the `transfer_id`. When you have handled it, say so:

```bash
-d '{"_func":"acknowledge","arrival_seqs":[41]}'     # → {"acknowledged":1}
```

| Rule | Detail |
|---|---|
| Until you acknowledge | Every `collect` returns the arrival again. So a crash loses nothing. Handle each `transfer_id` only once |
| `cursor` | For paging only. Pass the last `next_cursor`. It never removes an arrival |
| `acknowledge` | Lists `arrival_seq` values. There is no "up to". A repeat, or another application's id, changes nothing |
| Duplicates | The same transfer arriving twice is one arrival |
| Who gets one | Each active application bound to the contract when the transfer is stored. So create the receiving application before the first transfer |

### Webhook (optional)

A webhook tells your application that something has arrived, so it need not keep asking. It is only a nudge. The arrival still waits for `collect`, whatever happens to the webhook.

On the API Keys screen, Webhook sets a URL for an application. The secret is shown once. For each arrival the node sends a POST with:

- the fields `event`, `arrival_seq`, `transfer_id`, `contract_id`, `sender_node_id`, `file_name`, `file_size_bytes` and `received_at`;
- `X-DX-Signature: sha256=<HMAC-SHA256 of the body, keyed with the secret>`;
- `X-DX-Delivery`.

Answer with any 2xx. Otherwise the node retries after 30 s, 2 min, 8 min, 32 min, then hourly. After 8 attempts it marks the webhook `Failed`. A webhook may arrive more than once. The Arrivals tab on the Transfers screen shows what is waiting.

## 7. Good to know

- Order. Transfers on one contract to one receiver go one at a time, in order.
- Clocks. Keep node clocks in step (NTP). A message more than 5 minutes off is refused.
- Size. The whole package is held in memory and sent as one Base64 JSON message. Split very large data into several packages.
- Storage. Files are kept in `TSI_EXPORT_PATH`, which should be a persistent volume. Each transfer has its own folder, `<storage path>/<transfer_id>/<file_name>`. Files stored by releases before 0.5.0 stay where they are and are still read.
- Retention. An hourly job deletes finished payloads older than `retention_policy_days` and marks the transfer `Purged`. The record of the transfer stays. The content can no longer be viewed.

How the lane works inside is in [Architecture §6](../design/architecture.md#6-asynchronous-lane). For a walk-through by hand, see the [Local Testing Guide](local-testing-guide.md) §10.
