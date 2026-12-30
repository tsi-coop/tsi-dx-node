# Local P2P Testing Guide

**For:** developers who want to see how two nodes work, one step at a time.

**You will have:** two nodes on your own machine, a loan file sent from one to the other, and a live call answered in the same request. Allow about an hour.

**In a hurry?** The [example scripts](../../examples/scripts/README.md) do the same flow in a few commands. This guide does it by hand, so you see what each step is for.

This guide uses the **DPDP** pack. For the demo pack, use the [partner demo](../../examples/demo/README.md).

## The story

Node A is a **data fiduciary** (DF): it holds customers' data. Node B is its **data processor** (DP): it does work for Node A. Node B says what it will accept, in a contract. Node A sends data that fits it.

Three ideas come up again and again:

- **A role is permanent.** Each node is a consent manager (CM), a DF or a DP, chosen at setup.
- **Trust comes from the registry.** A node talks only to the nodes in a signed list. There is no handshake, and you cannot add a partner by hand.
- **The receiver writes the contract.** It says what the data must look like and which fields to hide.

Each step below ends with a *checkpoint*. Check it before you go on.

---

## 1. Files used

All are in the repository root. `examples/scripts/stack.sh` puts them together for you.

| File | Purpose |
|---|---|
| `docker-compose.yml` | The base: database, node and mock responder |
| `docker-compose.p2p.yml` | Adds the shared network `tsi-p2p-net` and publishes the HTTPS port |
| `docker-compose.v04.yml` | Adds test mode, the registry settings, and volumes named `dx_v04_*` |
| `.env.node-a`, `.env.node-b` | For each node: ports, database password, session secret and setup token. Development values |

## 2. What runs

| Part | Node A | Node B |
|---|---|---|
| Node container | `node-a-server-1` | `node-b-server-1` |
| Console, on your machine | `http://localhost:8082` | `http://localhost:8083` |
| HTTPS port, on your machine | `8443` | `9443` |
| Database, on your machine | `5434` | `5435` |

The two nodes share the Docker network `tsi-p2p-net`.

## 3. How the nodes talk

Each node listens on two ports inside its container.

| Port | Protocol | Used by |
|---|---|---|
| 8080 | HTTP | You: the console and the Client API |
| 8443 | HTTPS | The other node |

Between containers, nodes always use `8443`. The `9443` on Node B is only so that both can be reached from your machine.

Two kinds of certificate are involved. Do not mix them up.

- The **transport certificate** is built into the image. It only encrypts the connection. It is self-signed, for development.
- The **identity key** is yours (step 6). Your node signs every message with it. The other node checks the signature against the key the registry lists.

So trust comes from the signature, not from the TLS certificate. Pinning the registry key at the connection is planned (C13).

---

> **Prefer scripts?** Everything in sections 5-11 is also available as runnable shell scripts in [`examples/scripts/`](../../examples/scripts/README.md) - `./run-all.sh` performs setup, registry, contracts, an async transfer and a sync call against the two nodes below.

## 4. Environment Setup

### 4.1 Create the Shared Network

Run this once before the first launch. The network stays across restarts.

```bash
docker network create tsi-p2p-net      # "already exists" is fine
```

### 4.2 Build the image and start both nodes

From the repository root, build the image from your checkout, then start both nodes with their own databases, a mock responder and the registry settings:

```bash
mvn -q clean package -DskipTests && docker build -t tsi-dx-node:v0.5 .
cd examples/scripts
./stack.sh up          # Node A on :8082, Node B on :8083
```

The nodes start before there is a registry, and wait for it. You add it in step 7.

- `./stack.sh down` stops the nodes and keeps the data.
- `./stack.sh reset` stops them and deletes their data.

*Checkpoint:* the script ends with `Both nodes answer`.

### 4.3 What the helper sets

Both nodes run in **test mode** (`TSI_DX_NODE_MODE=test`). They read `registry.jws`, `trust-root.json` and `profile/` from `examples/scripts/.state/registry`. That folder is mounted read-only at `/etc/dx/registry`.

### 4.4 Verify Containers

```bash
docker ps --format "table {{.Names}}\t{{.Ports}}"
```

Expected output:

```
NAMES                  PORTS
node-b-server-1        0.0.0.0:8083->8080/tcp, 0.0.0.0:9443->8443/tcp
node-a-server-1        0.0.0.0:8082->8080/tcp, 0.0.0.0:8443->8443/tcp
node-a-database-1      0.0.0.0:5434->5432/tcp
node-b-database-1      0.0.0.0:5435->5432/tcp
node-a-mock-responder-1
node-b-mock-responder-1
```

### 4.5 Verify network reachability

Check that Node A can reach Node B. This checks the network only. Trust comes later, in step 7.

```bash
docker exec node-a-server-1 curl -sk -o /dev/null -w '%{http_code}\n' https://node-b-server-1:8443/index.html
```

`-k` accepts the self-signed development certificate.

*Checkpoint:* it prints `200` or `302`.

---

## 5. Node Bootstrapping

Set up each node in the browser. This creates its identity and first administrator.

**Choose the role with care.** It cannot be changed, and the registry must list the node with the same role. A CM cannot hold a data contract, so this example uses a DF and a DP.

**For Public FQDN, type the container name** (`node-a-server-1`), not `localhost` or your machine's address. The other node uses this name to reach you. **For the port, always type `8443`**.

### Bootstrap Node A

Open `http://localhost:8082/init.html`

| Field | Value |
|---|---|
| Immutable Node ID | `NODE-A-SOUTH` |
| Node Role | **DF** (data fiduciary). Permanent: it cannot be changed later |
| Public FQDN | `node-a-server-1` |
| Port (mTLS) | `8443` |
| Setup Token | `dev-node-a-setup-token` (the `TSI_DX_NODE_BOOTSTRAP_TOKEN` from `.env.node-a`) |

Fill in the administrator's email, name and password, then click **Establish Node Authority**.

### Bootstrap Node B

Open `http://localhost:8083/init.html`

| Field | Value |
|---|---|
| Immutable Node ID | `NODE-B-NORTH` |
| Node Role | **DP** (data processor). Permanent |
| Public FQDN | `node-b-server-1` |
| Port (mTLS) | `8443` |
| Setup Token | `dev-node-b-setup-token` (the `TSI_DX_NODE_BOOTSTRAP_TOKEN` from `.env.node-b`) |

Click **Establish Node Authority**.

*Checkpoint:* you can sign in to both consoles. Because cookies are kept per node, you can be signed in to both at once.

---

## 6. Sovereign Identity Generation (Private CA)

Now give each node the key it will sign with. The key must be **EC P-256**, because the registry lists only those. The node reads private keys in PKCS#8 format.

### 6.1 Node A Identity

```bash
# Generate an EC P-256 private key
openssl ecparam -name prime256v1 -genkey -noout -out node_a_raw.key

# Convert to PKCS#8 (required by Java backend)
openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \
  -in node_a_raw.key -out node_a.key

# Self-signed certificate - use node-a-server-1 as Common Name when prompted
openssl req -new -x509 -key node_a.key -out node_a.crt -days 365

# Convert to PEM
openssl x509 -in node_a.crt -out node_a.pem -outform PEM
```

### 6.2 Node B Identity

```bash
openssl ecparam -name prime256v1 -genkey -noout -out node_b_raw.key

openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \
  -in node_b_raw.key -out node_b.key

# Use node-b-server-1 as Common Name when prompted
openssl req -new -x509 -key node_b.key -out node_b.crt -days 365

openssl x509 -in node_b.crt -out node_b.pem -outform PEM
```

### 6.3 Activate Identity in the UI

On each node, open **Node Settings** and click **Import Sovereign Identity (.pem / .key)**.

| Node | Certificate file | Private key file |
|---|---|---|
| Node A | `node_a.pem` | `node_a.key` |
| Node B | `node_b.pem` | `node_b.key` |

Click **Activate Identity** on each node.

*Checkpoint:* each console says `Identity Active.`

---

## 7. The registry (trust)

Before the nodes can talk, the registry must list **both of them, with the public keys you just made**. For a local run, a small development tool writes the registry, trust root and profile:

```bash
cd examples/scripts
mvn -q -f ../.. test-compile org.codehaus.mojo:exec-maven-plugin:3.2.0:java \
  -Dexec.classpathScope=test -Dexec.mainClass=org.tsicoop.dxnode.devtools.DevRegistryTool \
  -Dexec.args="$PWD/.state/registry NODE-A-SOUTH node-a-server-1:8443 /path/node_a.pem NODE-B-NORTH node-b-server-1:8443 /path/node_b.pem"
```

(`02-identity-and-registry.sh` does steps 6 and 7 for you.)

The tool lists Node A as a DF with Node B as its processor. It adds a placeholder CM, because a DF must name one. The registry lasts 24 hours; run the tool again to renew it. It is **not** the registry used in conformance.

Then open **Registry** in each console and click **Refresh now**, or wait. There is nothing to add or accept: the page is read-only.

*Checkpoint:* each node shows a valid snapshot and lists the other as `Active`.

If not, the Registry page says why. Common causes:

- the snapshot has expired;
- it was signed by a key that is not in the trust root;
- this node's id or role is missing or different;
- the registry's key for the node does not match the certificate you activated.

---

## 8. Database Setup

`docker-compose.yml` mounts `db/` into `/docker-entrypoint-initdb.d`. On an empty volume Postgres runs `01_init.sql` to `10_protocol.sql` in order; there is nothing to do by hand.

There is **no upgrade path**: use a new volume. A 0.3 database cannot be reused, and moving a 0.4 node to 0.5 has not been tested.

---

## 9. Contract Model - Receiver Authority

A contract says what may be sent. Only the **receiving node** creates one, because it knows what it can accept. It invites partners. Each accepts or rejects. Only an `Active` participant may send or call.

The receiver can suspend one sender, or the whole contract, at any time. The block takes effect at once.

```
Node B (Receiver)          Node A (Participant)
──────────────────         ────────────────────
New Contract (Draft)
       │
  Invite Node A ──────────► receive_contract_invitation
                                     │
                             Accept/Reject
                                     │
       ◄──────────────── confirm_invitation / decline_invitation
       │
  Contract → Active
                             Transfer Logs → Initiate Transfer
                                     │
                             ──────────────────────────►
                             async: receive_transfer_stream
                             sync:  receive_sync_request

  [Receiver actions at any time]
  Suspend Sender ──────────► participant status → Suspended
                             (transfers rejected with HTTP 403)
  Suspend Contract ────────► contract status → Suspended
                             (all participants blocked)
```

---

## 10. Async Batch Transfer

Use the async lane to send a file and not wait. Node A sends; Node B receives. Before the file leaves Node A, the node checks it against the schema (called **L1**) and masks personal data (called **L2**).

### 10.1 Create an Async Contract on Node B

On **Node B** (`http://localhost:8083`) → **Data Contracts → New Contract**:

- **Contract Name:** `Weekly Loan Applications`
- **Data Format:** JSON
- **Interaction Type:** Async (Batch Transfer)
- **Retention Policy:** 30 days

Click **Register Contract**. The contract is saved as Draft, owned by Node B.

**JSON Schema Definition** (paste in Step 2 of the wizard):

The message has two parts. `dpdp_ref` says why you may send the data. `payload` holds your fields. Describe `payload` in the schema. The masking rules apply to fields inside it.

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "required": ["dpdp_ref", "payload"],
  "properties": {
    "dpdp_ref": { "type": "object" },
    "payload": {
      "type": "object",
      "required": ["applicant_id", "mobile", "product", "amount"],
      "properties": {
        "applicant_id": { "type": "string", "x-pii": true },
        "mobile":       { "type": "string", "x-pii": true },
        "product":      { "type": "string", "enum": ["loan", "credit_card", "insurance"] },
        "amount":       { "type": "number" },
        "pincode":      { "type": "string" }
      }
    }
  }
}
```

In Step 3, assign PII rules for `applicant_id` and `mobile` (e.g. Hash, Mask, Tokenise).

### 10.2 Invite Node A

On **Node B** → Data Contracts → `Weekly Loan Applications` → **Invite** → select **Node A** → **Send Invitations**.

### 10.3 Accept on Node A

On **Node A** (`http://localhost:8082`) → **Data Contracts** → locate `Weekly Loan Applications` (status: Invited) → **Accept**.

Node A transitions to Active participant. Node B's contract transitions to Active.

### 10.4 Initiate a Transfer from Node A

**Via the UI:** Node A → **Transfer Logs → Initiate Transfer** → select `Weekly Loan Applications [ASYNC]` → upload a JSON file → **Upload & Start**.

Sample payload (save as `test_payload.json`):

```json
{
  "dpdp_ref": {
    "basis": { "type": "CONSENT", "artefact_id": "pca_demo_0001" },
    "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_0123456789ab" },
    "purpose_code": "LOAN_PROCESSING"
  },
  "payload": {
    "applicant_id": "A-1001",
    "mobile": "9876543210",
    "product": "loan",
    "amount": 250000
  }
}
```

`subject_ref.id` is a token: `sub_` and 12 to 64 hex digits. Never use a person's handle, such as `ravi@bank.example`. A handle or unknown scheme is refused with `ERR_INVALID_REQUEST`. A missing `dpdp_ref` is refused with `ERR_BASIS_MISSING`.

**Via curl:**

```bash
B64=$(base64 -w 0 test_payload.json)

curl -s -X POST http://localhost:8082/api/admin/transfers \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <your-admin-token>" \
  -d "{
    \"_func\": \"initiate_transfer\",
    \"contract_id\": \"<uuid-of-async-contract>\",
    \"file_name\": \"test_payload.json\",
    \"file_data\": \"$B64\",
    \"file_size\": $(wc -c < test_payload.json)
  }"
```

Expected: `{ "success": true, "transfer_id": "..." }`

### 10.5 Verify

| Check | Where |
|---|---|
| Status: Delivered | Node A → Transfer Logs → Async → Completed |
| Status: Received | Node B → Transfer Logs → Async → Completed |
| PII fields transformed | Node B → Transfer Logs → View File - `applicant_id` and `mobile` anonymised |
| TRANSFER audit events | Both nodes → Audit Trail |
| Sequence increments | Send a second file: its number is higher |

*Checkpoint:* Node B shows the file, with `applicant_id` and `mobile` hidden. The raw values never left Node A.

---

## 11. Sync Request / Response Transfer

Use the sync lane when you need the answer now. Node A asks. Node B passes the question to an internal service, the **responder**, and returns its answer in the same call. The request is checked and masked; the reply is masked.

### 11.1 Start the Mock Responder on Node B

The mock responder starts with Node B (`./stack.sh up`), as the container `node-b-mock-responder-1`.

Verify it is reachable from inside the Node B server container:

```bash
docker exec node-b-server-1 wget -qO- --post-data='{"test":1}' \
  --header='Content-Type: application/json' http://mock-responder:8099/eligibility
# Expected: {"result":"ok"}
```

**What is the mock responder?** In real use, the responder is your own service, such as an eligibility engine or a CRM lookup. Here, a small stand-in (`test/mock_responder.py`) answers `{"result":"ok"}` to any request.

> **Why `mock-responder` and not `localhost`?** Inside a container, `localhost` means that container only. Containers in one Compose project reach each other by service name.

If an existing sync contract points at `localhost`, change its responder URL with **Edit** on the contract.

### 11.2 Create a Sync Contract on Node B

On **Node B** → **Data Contracts → New Contract**:

- **Contract Name:** `Loan Eligibility Check`
- **Data Format:** JSON
- **Interaction Type:** Sync (Request / Response)
- **Responder URL:** `http://mock-responder:8099/eligibility`
- **Timeout:** `10000` ms

Click **Register Contract**. The responder URL stays on Node B. It is **never sent to partners**.

**JSON Schema Definition:**

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "required": ["dpdp_ref", "payload"],
  "properties": {
    "dpdp_ref": { "type": "object" },
    "payload": {
      "type": "object",
      "required": ["customer_id", "mobile", "product"],
      "properties": {
        "customer_id": { "type": "string", "x-pii": true },
        "mobile":      { "type": "string", "x-pii": true },
        "product":     { "type": "string", "enum": ["loan", "credit_card", "insurance"] },
        "pincode":     { "type": "string" }
      }
    }
  }
}
```

You may also describe the reply, as `response_schema` in the contract's metadata. A reply that does not match is refused with `502 ERR_INVALID_RESPONSE`.

In Step 3, assign PII rules for `customer_id` and `mobile`.

### 11.3 Invite Node A

Node B → Data Contracts → `Loan Eligibility Check` → **Invite** → select **Node A** → **Send Invitations**.

### 11.4 Accept on Node A

Node A → Data Contracts → `Loan Eligibility Check` (status: Invited) → **Accept**.

### 11.5 Execute a Sync Request from Node A

**Via the UI:** Node A → **Transfer Logs → Initiate Transfer** → select `Loan Eligibility Check [SYNC]` → enter payload → **Send Request**.

Sample payload:

```json
{ "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_demo_0002" },
                "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_ba9876543210" }, "purpose_code": "ELIGIBILITY_CHECK" },
  "payload": { "customer_id": "C-001", "mobile": "9876543210", "product": "loan" } }
```

The governed response appears inline in the modal on success.

**Via the Client API:**

```bash
curl -s -X POST http://localhost:8082/api/client/dx \
  -H "Content-Type: application/json" \
  -H "X-API-Key: <your-app-api-key>" \
  -H "X-API-Secret: <your-app-api-secret>" \
  -d '{
    "_func": "execute_sync_request",
    "contract_id": "<uuid-of-sync-contract>",
    "request_payload": { "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_demo_0002" }, "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_ba9876543210" }, "purpose_code": "ELIGIBILITY_CHECK" }, "payload": { "customer_id": "C-001", "mobile": "9876543210", "product": "loan" } },
    "idempotency_key": "test-001"
  }'
```

Expected: `{ "success": true, "response_payload": { "result": "ok" }, "duration_ms": 42 }`

### 11.6 Verify

| Check | Where |
|---|---|
| Sync audit row (caller) | Node A → Transfer Logs → Sync |
| Sync audit row (receiver) | Node B → Transfer Logs → Sync |
| Sync Calls (24h) counter | Dashboard stat card |
| `interaction_type: sync` badge | Data Contracts list |
| Participants column | Node B → Data Contracts - shows Node A as Active |
| Contract Inspector | Participants section shows Node A with status Active |

*Checkpoint:* the call returns `{"result":"ok"}`, and both nodes show one row for it.

---

## 12. Advanced Tests

Try these to see what the node refuses, and how it recovers.

### Multi-Participant

Works identically for async and sync contracts. After Node A is Active:

1. Node B → invite **Node C** on the same contract
2. Node C → accept
3. Node C → Initiate Transfer using the same contract

Verify that audit logs on Node B attribute each transfer to its correct sender.

### Receiver Deactivation

**Suspend a sender (participant-level):**

1. On **Node B** → Data Contracts → `Weekly Loan Applications` → **Inspect**
2. In the Participants section, click **Suspend** next to Node A
3. Node A's participant status changes from `Active` → `Suspended`

Verify the block from Node A:

```bash
B64=$(base64 -w 0 test_payload.json)

curl -s -X POST http://localhost:8082/api/admin/transfers \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <your-admin-token>" \
  -d "{
    \"_func\": \"initiate_transfer\",
    \"contract_id\": \"<uuid-of-async-contract>\",
    \"file_name\": \"blocked.json\",
    \"file_data\": \"$B64\",
    \"file_size\": $(wc -c < test_payload.json)
  }"
```

Expected: HTTP 400 `Contract not found, not an async contract, or local node is not an active participant.`

Also confirm that `Weekly Loan Applications` no longer appears in Node A's transfer initiation dropdown - the UI filters on `participant_status === 'Active'`.

**Suspend an entire contract (contract-level):**

1. On **Node B** → Data Contracts → `Weekly Loan Applications` → **Suspend** (orange button in the table row)
2. Contract status changes from `Active` → `Suspended`

Every sender on the contract is now blocked. The row shows `Inspect` in place of `Suspend`.

Both deactivation actions are written to the Audit Trail on Node B (`CONTRACT_PARTICIPANT_SUSPENDED` and `CONTRACT_SUSPENDED`).

### Authorisation Rejection

Nodes sign their calls. So a `curl` that you write by hand, with only the handshake header, is refused at once:

```bash
curl -s -X POST http://localhost:8083/api/admin/transfers \
  -H "Content-Type: application/json" \
  -H "X-DX-P2P-HANDSHAKE: DX-P2P-PROTOCOL-V1" \
  -d '{"_func":"receive_transfer_stream","contract_id":"<uuid-of-contract>","sender_node_id":"UNINVITED-NODE",
       "transfer_id":"00000000-0000-0000-0000-000000000000","file_name":"test.json","file_data":"e30=",
       "sequence_number":1,"message_timestamp":"2026-01-01 00:00:00.0"}'
```

Expected: HTTP 401 `Peer request is not signed.`

To test the receiver's other checks, use `examples/scripts/06-negative-tests.sh`. It signs calls with Node A's key, as a real partner would. The cases are listed in [examples/scripts/README.md](../../examples/scripts/README.md#negative-test-scenarios-06-negative-testssh).

### Replay Protection - Async (Sequence Number)

A replay is an old message sent again. Each transfer has a sequence number and a time. The receiver refuses with `403` a number that is not higher than the last, or a time more than 5 minutes off. Transfers on one contract go one at a time, so a number is never reused. See scenarios R03 and R04 in `06-negative-tests.sh`.

### Replay Protection - Sync (Nonce)

Each call carries a nonce, a number used once. The receiver refuses a repeat with `403` (scenario R11).

Sending the same `idempotency_key` twice is different. It is **not** an error. You get the first reply again, with `"idempotent_replay": true`, and the partner is not called (scenario S15b).

### Automatic Retry (Async)

Stop Node B's server, initiate a transfer from Node A, and watch its status:

```bash
docker stop node-b-server-1
# initiate a transfer on Node A, then poll get_transfer_status
docker start node-b-server-1
```

The transfer returns to `Pending` with an error message such as `Peer unreachable ... attempt 1 of 5, retrying in 30s`, and becomes `Delivered` once Node B is back. Node B holds one copy.

### Circuit Breaker (Sync Only)

Stop the mock responder on Node B. Then send 6 sync calls from Node A. The 6th fails at once with `503`, without waiting for the timeout. Other services are not affected. See it on **Transfer Logs → Sync**.

```bash
docker stop node-b-mock-responder-1
# ... send 6 requests from Node A ...
docker start node-b-mock-responder-1
# Verify calls resume
```

---

## 13. Async vs Sync Comparison

| | Async | Sync |
|---|---|---|
| Who creates the contract | Receiver | Receiver |
| Who can initiate | Active participants | Active participants |
| Transfer payload | File (JSON or CSV) | JSON object |
| Response | None (queued, polled) | Inline HTTP 200 |
| Governance on send | L1 schema + L2 PII | L1 schema + L2 PII |
| Governance on receive | - | L2 PII only (response schema differs) |
| Audit table | `data_transfers` | `sync_audit_log` |
| Replay protection | Sequence number monotonicity | Nonce TTL (`sync_nonces` table) |
| Circuit breaker | None | Opens after 5 consecutive failures |
| Responder config | None needed | `sync_responder_url` in contract metadata (receiver-only) |

---

## 14. Teardown

From `examples/scripts/`:

```bash
./stack.sh down      # stop both nodes, keep their data
./stack.sh reset     # stop both nodes, delete their volumes and the script state
```

Use `stack.sh`, not `docker compose -p node-a down -v`. A plain Compose command does not know the `dx_v04_*` volumes, so they would stay.

```bash
docker network rm tsi-p2p-net      # only when nothing else uses it
```

---

## 15. Troubleshooting

**Server and database logs - Node A**

```bash
docker compose -p node-a logs -f server
docker compose -p node-a logs -f database
```

**Server and database logs - Node B**

```bash
docker compose -p node-b logs -f server
docker compose -p node-b logs -f database
```

**The other node never becomes `Active`**

Open **Registry** on the node. It shows the snapshot, how long it is valid, why the last refresh was refused, and the partners.

| Symptom | Likely cause |
|---|---|
| "No registry is configured" | `TSI_DX_NODE_REGISTRY_FILE`, `_REGISTRY_TRUST_ROOT` or `_PROFILE_DIR` not set, or the files are not mounted (`./stack.sh up` sets and mounts them) |
| "Waiting for trust root and profile" in the server log | The files are not there yet. The node retries; run step 7 |
| Refresh refused: `SNAPSHOT_SIGNATURE` | The registry was signed by a key that is not in the trust root file |
| Refresh refused: `SNAPSHOT_STALE` | The new snapshot's sequence number is not greater than the one held |
| Refresh refused: `SNAPSHOT_EXPIRED` | Past `valid_until` (24 hours at most). Re-issue it |
| Refresh refused: `SNAPSHOT_ENVIRONMENT` | A `test` snapshot on a production node, or the reverse |
| "initialised as DF but the registry lists it as DP" | The role chosen at setup differs from the registry's. The role cannot be changed; fix the registry or re-initialise on a fresh database |
| "This node is not in the registry" | The registry has no entry with this node's id |
| A peer listed but calls fail with `ERR_ROLE_NOT_PERMITTED` | The role policy does not allow that call, for example a processor the fiduciary did not declare |
