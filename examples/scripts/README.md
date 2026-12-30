# Example scripts

**For:** developers who want to see two nodes work, and learn the API from working calls.

**You will have:** two nodes on your machine, set up, with contracts, a file sent and a live call answered. The full run takes about 15 minutes.

The scripts use only the nodes' public HTTP API, with the **DPDP** pack. Read a script to see exactly what your own application would send. The same flow by hand is in the [Local Testing Guide](../../docs/guides/local-testing-guide.md).

## Quick start

From the repository root:

```bash
mvn -q clean package -DskipTests && docker build -t tsi-dx-node:v0.5 .
cd examples/scripts
./stack.sh up
./run-all.sh
```

*Checkpoint:* the run ends with `All example steps passed`.

The sections below explain what you need and what each step does. For the ideas behind them, see the [Architecture](../../docs/design/architecture.md), and the [async](../../docs/guides/asynchronous-integration-guide.md) and [sync](../../docs/guides/synchronous-integration-guide.md) guides.

## What you need

- `curl`, `jq`, `openssl`, `base64`, `mvn` and Docker.
- **Two running nodes** (below). The scripts do not start them. If a node is down, step 01 says `Cannot reach http://localhost:8082/...`.
- **The setup tokens.** The defaults match `.env.node-a` and `.env.node-b`. If you started the nodes with your own tokens, export `SETUP_TOKEN_A` and `SETUP_TOKEN_B` first.
- If you removed the token after setup, step 01 gets `503`. Skip step 01, or set the token again.
- A test database. The scripts can be run again, but they add contracts, applications and API keys.

## Start Node A and Node B

**Node A is a data fiduciary (DF). Node B is its data processor (DP).** Roles are fixed, and the nodes trust each other only through a signed registry. The test registry also lists a placeholder consent manager, because a fiduciary must name one.

`stack.sh` starts both nodes, each with its own database and a mock responder. Build the image first, from the repository root:

```bash
cd "$(git rev-parse --show-toplevel)"
mvn -q package -DskipTests && docker build -t tsi-dx-node:v0.5 .
docker network create tsi-p2p-net      # once; ignore "already exists"

cd examples/scripts
./stack.sh up        # Node A on localhost:8082, Node B on localhost:8083
./stack.sh down      # stop, keep data      ./stack.sh reset   # stop, delete the volumes and .state
```

The data is kept in volumes named `dx_v04_*`, so it never mixes with 0.3 or earlier data. There is no tested upgrade from 0.4: after a 0.4 run, use `./stack.sh reset` first.

`stack.sh` gives each node the test settings and the registry folder, `.state/registry` (see `docker-compose.v04.yml`). The nodes may start before step 02 writes the registry. They wait for it.

Check both are up before running any script (the first build takes a few minutes):

```bash
docker ps --filter name=node- --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
curl -s -o /dev/null -w 'node-a: %{http_code}\n' http://localhost:8082/index.html
curl -s -o /dev/null -w 'node-b: %{http_code}\n' http://localhost:8083/index.html
```

Both `curl` lines should print `200`. Then:

```bash
cd examples/scripts
./run-all.sh
```

**Use `stack.sh`, not `docker compose`.** It passes the settings each node needs. A plain `docker compose up` uses other names but the same ports, so you may see `port is already allocated`. If you did that, run `docker compose -p tsi-dx-node down`.

To stop or remove the nodes and the example data, see [Teardown](#teardown).

## The scripts

| Script | What it does | API calls |
|---|---|---|
| [`01-node-setup.sh`](01-node-setup.sh) | Initialise each node: node identity + first administrator | `registeradmin`, `login`, `get_node_config` |
| [`02-identity-and-registry.sh`](02-identity-and-registry.sh) | Generate an EC P-256 key and certificate per node, activate them, write the example registry, trust root and profile (development helper), and wait until each node lists the other as an Active partner | `import_node_certificate`, `refresh_registry`, `list_partners`, `registry_status` |
| [`03-define-contract.sh`](03-define-contract.sh) | Receiver authors an async and a sync contract, invites the sender, sender accepts | `create_contract`, `invite_node`, `accept_contract`, `get_contract`, `list_contracts` |
| [`04-async-transfer.sh`](04-async-transfer.sh) | Send a governed package, track it to `Delivered`, show what the receiver stored | `create_app`, `generate_api_key`, client `initiate_transfer`, `get_transfer_status`, `list_transfers`, `get_transfer_payload` |
| [`05-sync-call.sh`](05-sync-call.sh) | Real-time request/response through the responder; shows the audit row on both nodes. `--invalid` demonstrates L1 rejection | client `execute_sync_request`, `list_sync_audit_logs` |
| [`06-negative-tests.sh`](06-negative-tests.sh) | Things that must be refused, for both lanes: bad input, missing authority, unsafe file names, replays, responder failures, contract lifecycle, node security. Asserts the expected status for each and exits non-zero on any surprise. **[Full test case list](#negative-test-scenarios-06-negative-testssh)** | client API, plus partner-endpoint calls as a peer node would make them |
| [`08-trace-and-deadline.sh`](08-trace-and-deadline.sh) | Three hops through two nodes with a relay application that calls back through its own node: the same trace id on every hop in both nodes' audit records, a budget that shrinks (8000 > 7765 > 6265 > 6040 ms), an 8 s service at the end cut off at the caller's 4 s budget with `ERR_DEADLINE_EXCEEDED` (not held against the circuit breaker), a refusal with no budget left, malformed values refused, and the async lane carrying the trace | `execute_sync_request` with `trace_id`/`deadline_ms`, `list_sync_audit_logs`, `list_breakers` |
| [`10-node-keys.sh`](10-node-keys.sh) | The transport key is EC P-256 and its exported JWK equals the certificate's key; replacing it is refused unless asked for; artefact keys are made, rotated and retired, the JWKS holds public keys only and keeps a retired key; the keys survive a node restart; node B is given a new transport key and then its own identity is put back | `get_transport_public_key`, `generate_transport_key`, `generate_artefact_key`, `rotate_artefact_key`, `get_artefact_jwks`, `export_registry_keys` |
| [`11-test-mode-and-export.sh`](11-test-mode-and-export.sh) | The node reports test mode and the console carries the banner; a key id without `test-` is refused in test mode; one trace id exported on both nodes (the call, its status and duration, no payload); a time range; refusals; the export is itself audited | `registry_status`, `generate_artefact_key`, `export_audit`, `list_audit_logs` |
| [`07-retry-and-resend.sh`](07-retry-and-resend.sh) | A contract with its own retry setting (3 tries); Node B is stopped so every try fails; the transfer ends `Failed` after exactly 3 attempts, the final failure is a stored audit event with the attempt count, and after Node B is back the transfer is resent, delivered and held once. Needs Docker (it stops and starts the Node B container); skipped without it | `create_contract`, `resend_transfer`, `list_audit_logs` |
| [`09-responder-auth.sh`](09-responder-auth.sh) | The node signs calls to the responder; the secret is shown once; direct calls with no, wrong or stale signatures are refused; rotation | admin `create_contract`, `rotate_responder_secret`, client `execute_sync_request` |
| [`run-all.sh`](run-all.sh) | Runs 01-11 in order and stops at the first failure | |


## Roles

The scripts follow the receiver-authority model: **Node B receives.** It writes the contracts and hosts the responder. **Node A sends and calls.** It is invited, accepts, and its application sends data or asks. Data flows from A to B.

The scripts follow this rule because the receiver knows what it can accept.

## Running one step at a time

Each script can run alone. It reads what earlier steps saved in `.state/`.

```bash
./01-node-setup.sh                 # or: ./01-node-setup.sh a
./02-identity-and-registry.sh
./03-define-contract.sh            # or: async | sync
./04-async-transfer.sh [file.json] # default payloads/async-sample.json; run again to send more
./05-sync-call.sh [file.json]      # default payloads/sync-sample.json
./05-sync-call.sh --invalid        # expect HTTP 400 from the contract schema
./06-negative-tests.sh             # add --circuit-breaker to also trip the breaker (~70 s more)
```

## Configuration

Environment variables, with defaults that match the Local Testing Guide (full list in [`lib/common.sh`](lib/common.sh)):

| Variable | Default | Meaning |
|---|---|---|
| `NODE_A_URL`, `NODE_B_URL` | `http://localhost:8082`, `:8083` | Browser/API endpoint of each node |
| `NODE_A_ID`, `NODE_B_ID` | `NODE-A-SOUTH`, `NODE-B-NORTH` | Immutable node IDs |
| `NODE_A_HOST`, `NODE_B_HOST` | `node-a-server-1`, `node-b-server-1` | Name each node advertises to its partner; must resolve from the other container and be covered by the transport certificate |
| `P2P_PORT` | `8443` | Container-side HTTPS port used between nodes (not the host-mapped one) |
| `SETUP_TOKEN_A`, `SETUP_TOKEN_B` | `dev-node-a-setup-token`, `dev-node-b-setup-token` | Must equal each node's `TSI_DX_NODE_BOOTSTRAP_TOKEN` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | `admin@example.org`, `Passw0rd!x` | First administrator on both nodes |
| `SYNC_RESPONDER_URL` | `http://mock-responder:8099/eligibility` | Where Node B forwards sync requests |
| `SYNC_TIMEOUT_MS` | `10000` | Sync call time budget |
| `DX_STATE_DIR` | `examples/scripts/.state` | Generated keys, certificates, IDs and API keys |
| `WAIT_SECS` | `60` | How long polling steps wait |

Example against nodes on other ports:

```bash
NODE_A_URL=http://localhost:18082 NODE_B_URL=http://localhost:18083 ./run-all.sh
```

## What each step shows

1. **Setup.** Without the setup token, a node cannot be claimed. A second setup gets `409`.
2. **Identity and registry.** There is no handshake. After a refresh, each node shows the other as `Active`, with the key the registry lists. The test registry lasts 24 hours; run step 02 again for a fresh one. It is not the registry used in conformance.
3. **Contracts.** The receiver's contract starts as `Draft`. It becomes `Active` on both nodes when the sender accepts.
4. **Async.** The sender masks before sending. What the receiver stores shows `applicant_id` hashed and `mobile` masked.
5. **Sync.** The reply comes back inside the call. Both nodes record it, with the personal data already masked.
6. **Negative tests.** Everything that must be refused, with a pass or fail table at the end.

## Negative test scenarios (`06-negative-tests.sh`)

There are 95 scenarios: 92 by default, and 3 more with `--circuit-breaker`. A node is only safe if it refuses the right things. So each case sends something that must be refused, or a control that must still work. It checks the status and the error. The script exits with an error on any surprise.

How it works:

- **Your example contracts are left alone.** Each run creates extra contracts (`Negative Test ... <timestamp>`) and two temporary applications, because some cases suspend or break them.
- **Cases marked *peer*** call the receiver as a partner node would, signed with Node A's key. They test the receiver's own checks.
- **Slow cases.** `--circuit-breaker` adds S20 to S24, about 70 seconds.
- **Time zone.** Replay checks write times in `NODE_TZ` (default `Asia/Kolkata`, as in the image).

### Async lane

| ID | Scenario | Expected |
|---|---|---|
| A01 | `initiate_transfer` with no API key headers | `401` |
| A02 | Wrong API secret | `401` |
| A03 | Unknown API key | `401` |
| A04 | `file_data` is not valid Base64 | `400` |
| A05 | `file_data` is not valid JSON on a `format: json` contract (fail-fast) | `400` |
| A06 | `file_name` / `file_data` missing | `400` |
| A07 | Unknown function name | `400` |
| A08 | Contract id does not exist | `403` |
| A09 | Application not authorised for the contract | `403` |
| A10 | `get_transfer_status` for a transfer that is not yours | `403` |
| A10b | Async transfer on a **sync** contract | `403` |
| A11.1-5 | Unsafe `file_name` on the sender API: `../../../../tmp/dx-pwned`, `/etc/dx-pwned`, `sub/dir.json`, `..\evil.json`, `..` | `400` |
| A12 | Control: a plain `file_name` is still accepted | `201` |
| A13a/b | Payload that breaks the contract schema: accepted for processing, then the transfer ends `Failed` with a validation error before it leaves the node | `201`, then `Failed` |
| A14 | Contract suspended by the receiver, then a transfer is initiated | `403` |
| A15 | Six transfers started at the same moment on one contract all arrive (sequence numbers never collide) | all `Delivered` |
| A16a/b | Contract with `retention_policy_days: 0`: after a maintenance run the stored payload is deleted and the transfer is marked purged | payload present, then gone |
| A17 | Two transfers with the same `file_name` | each keeps its own content |

### Receiver peer endpoint, async (*peer*)

| ID | Scenario | Expected |
|---|---|---|
| R01 | `file_name` with `../` segments | `400` |
| R02 | Body names a sender that is not a participant of the contract | `401` |
| R03 | Message timestamp outside the 5-minute window (stale replay) | `403` |
| R04 | Sequence number not greater than the last received (replay) | `403` |
| R05 | The same call without the handshake header | `401` |
| R06 | *peer:* a `transfer_id` that belongs to another contract is reused | `409` |
| V01 | Payload breaks the receiver's own schema (a sender skipped L1) | `400` |
| V02 | PII sent in clear: `applicant_id` not hashed, `mobile` not masked (a sender skipped L2) | `400` |
| D01 | A consent handle (`ravi@nidhicm.example.in`) as `subject_ref.id` (DL-003) | `400` `ERR_INVALID_REQUEST` |
| D02 | A malformed subject token (`sub_xyz`) | `400` `ERR_INVALID_REQUEST` |
| D03 | An unknown subject scheme | `400` `ERR_INVALID_REQUEST` |
| D04 | The old top-level payload shape: no `dpdp_ref` basis | `400` `ERR_BASIS_MISSING` |
| D05 | A CEF v1 document: CEF is gone | `400` |
| V03 | Contract is a sync contract, not async | `403` |
| V04 | Contract does not exist on the receiver | `403` |
| V05 | Control: a correctly governed payload is accepted | `200` |
| V06 | The same transfer delivered again after a lost answer: acknowledged, not stored twice | `200` `duplicate` |

### Peer authentication (*peer*)

| ID | Scenario | Expected |
|---|---|---|
| P01 | Handshake header but no signature | `401` |
| P02 | Signed with a key that is not Node A's | `401` |
| P03 | Signature timestamp 10 minutes old | `401` |
| P04 | The same request id used twice (a captured request replayed) | `401` |
| P05 | Request addressed to a different node | `401` |
| P06 | A node signing as a partner it is not (identity not registered / wrong key) | `401` |
| P07 | Body names a different sender than the signer | `401` |
| P08 | `probe` is no longer exempt: there is no unsigned bootstrap | `401` |
| P09 | An unsigned partnership proposal: trust comes from the registry only | `401` |
| P10 | Even a signed partnership proposal: the handshake no longer exists | `400`/`401`/`403` |

### Sync lane

| ID | Scenario | Expected |
|---|---|---|
| S01 | Wrong API secret | `401` |
| S02 | Request breaks the contract schema (L1): required fields missing | `400` |
| S03 | Wrong field type (`mobile` sent as a number) | `400` |
| S04 | `request_payload` missing | `400` |
| S05 | `contract_id` missing | `400` |
| S06 | Contract id does not exist | `403` |
| S07 | Contract is async, not sync | `403` |
| S08 | Application not authorised for the contract | `403` |
| S09 | Control: a valid call still succeeds | `200` |
| S10 | Responder refuses the connection | `5xx` |
| S11 | Responder does not answer within `sync_timeout_ms` (2 s) | `5xx` |
| S12 | The failed call appears in the caller's `sync_audit_log` as `ERROR` / `TIMEOUT` | present |
| S13 | A healthy contract still works after two failures (a success resets the breaker) | `200` |
| S14 | Contract suspended by the receiver, then a call is made | `403` |
| S30 | Reply matches the contract's declared `response_schema` (control) | `200` |
| S31 | The responder replies outside the declared response schema (C7) | `502` `ERR_INVALID_RESPONSE` |
| S32 | The same again: a bad reply is a refusal, not an outage | `502` `ERR_INVALID_RESPONSE` |
| S33 | A bad reply on one contract leaves another contract working | `200` |
| E16 | `response_schema` on an async contract | `400` |
| E17 | `response_schema` that is not a JSON Schema object | `400` |
| S15a | First call with a new `idempotency_key` runs | `200` |
| S15b | Same key, same request: the recorded answer is returned and the partner is not called again | `200` `idempotent_replay` |
| S15c | Same key, different request | `400` |
| S15d | The partner executed it once (one audit row on the receiver) | 1 row |
| S16a/b | Contract with a `HASH` rule on `customer_id`: the receiver saw the SHA-256 of the value exactly once, not a hash of a hash | hash of `C-001` |
| S20 | `--circuit-breaker` only: after 5 consecutive failures of one service the 6th call fails fast | `503` *circuit open for service* |
| S21 | ...the same partner's other (healthy) service is not affected: the breaker is per partner **and** service (C8) | `200` |
| S22 | ...the console view (`list_breakers`) lists the dead service as `OPEN` and has no entry for the healthy one | `OPEN` |
| S23 | ...after the 60 s cooldown one trial call is let through (and fails again: the responder is still dead) | `5xx` |
| S24 | ...a failed trial opens the breaker again at once | `503` |

### Receiver peer endpoint, sync (*peer*)

| ID | Scenario | Expected |
|---|---|---|
| R10 | First use of a nonce | `200` |
| R11 | The same nonce again (replay) | `403` |
| R12 | Nonce missing | `400` |
| R13 | The same call without the handshake header | `401` |
| R14 | Handshake header but no signature | `401` |
| R15 | Request breaks the receiver's schema | `400` |
| R16 | `mobile` sent in clear: the caller skipped the mask | `400` |

### Editing contracts

| ID | Scenario | Expected |
|---|---|---|
| E01 | Receiver edits name, timeout and retention of an Active sync contract | `200` |
| E02 | The participant's copy follows (name, timeout, retention) | copy updated |
| E03 | Receiver changes the responder URL of an Active contract | `200` |
| E04 | The responder URL is never sent to the participant | absent on Node A |
| E05 | Responder URL that is not `http(s)` | `400` |
| E06 | Responder URL cleared on a sync contract | `400` |
| E07 | Sync settings (`sync_timeout_ms`) on an async contract | `400` |
| E08 | Anonymisation rules of an Active, invited contract are frozen | `403` |
| E09 | Edit with nothing to change | `400` |
| E10 | A participant (not the receiver) tries to edit | `403` |
| E11 | A Suspended contract is edited | `403` |
| E12 | A Draft nobody was invited to: anonymisation rules can still change | `200` |
| E13 | *peer:* a partner that does not own the contract tells this node to suspend it | `403` |
| E14 | *peer:* a partner that does not own the contract pushes an update | `403` |
| E15 | *peer:* a partner confirms an invitation on behalf of another node | `403` |
| E18 | *peer:* control: an active participant repeats its acceptance | `200` |
| E19 | *peer:* a suspended participant accepts again | `403` |

### Node security

| ID | Scenario | Expected |
|---|---|---|
| N01 | Console page (`dashboard.html`) without a session | `302` to login |
| N02 | `index.html` (login) stays public | `200` |
| N03 | Admin API without a JWT | `401` |
| N04 | Peer handshake header on an admin function (`list_contracts`) | `401` |
| N05 | Malformed JWT | `401` |
| N06 | `registeradmin` with a wrong setup token | `401` |
| N07 | Login with a wrong password | `401` |
| N08 | Admin token forged with the old built-in signing key | `401` |

### Not automated

These need a container to be stopped or the node to be started with a different environment, so the script leaves them to you.

| Scenario | How to check by hand | Expected |
|---|---|---|
| Receiver offline during an async transfer | `docker stop node-b-server-1`, run `./04-async-transfer.sh` or `initiate_transfer`, watch `get_transfer_status`, then `docker start node-b-server-1` | `Pending` with *attempt 1 of 5, retrying in 30s*, then `Delivered`; one `Received` row on Node B |
| Receiver offline for longer than the retry budget (about 40 min) | as above, leave it stopped | `Failed` after 5 attempts |
| Node started without a JWT secret in production mode | start a node with `TSI_DX_NODE_ENV=production` and no `TSI_DX_NODE_JWT_SECRET` | the application refuses to start |
| Nonce clean-up | `run_maintenance` reports `nonces_removed` once rows are 24 h past expiry | rows removed |
| Sync responder container stopped | `docker stop node-b-mock-responder-1`, run `./05-sync-call.sh` | `5xx` (S10 covers the same path with an unreachable address) |
| Certificate or hostname mismatch | use a hostname outside the transport certificate's SANs | `Trust Denied` at the TLS connection |

### Remaining limits (not asserted)

- The Jetty connector does not require client certificates. Peers are authenticated by the message signature, which holds behind a TLS-terminating proxy; still keep the P2P port reachable only from partners.
- Every peer call must be signed. There is no unsigned bootstrap and no partner handshake: an unsigned `probe` or partnership proposal is refused with `401`, and a node the registry does not list or lists as suspended is refused too.
- Node identity private keys are stored in the node database as PEM text. Protect the database and its backups accordingly.
- Sequence ordering, the circuit breaker and the replay cache are per node process; run one node process per database.
- A purged payload is deleted from the storage path; copies in backups of that volume are outside the node's control.

## Teardown

Run from `examples/scripts/`.

**1. Stop the nodes, keep everything.** Containers are removed; databases and `.state/` are kept, so `./stack.sh up` brings the same nodes back and the scripts carry on where they were.

```bash
./stack.sh down
```

**2. Remove the nodes and all example data.** This deletes both nodes' volumes (identity, administrator, contracts, transfers, applications, API keys and stored payloads) and `.state/`, whose keys and IDs would no longer match anything.

```bash
./stack.sh reset
```

A plain `docker compose -p node-a down -v` is not enough: without the overlays Compose does not name the `dx_v04_*` volumes, so they survive.

**3. Remove the rest.**

```bash
docker network rm tsi-p2p-net                       # shared peer network; only if no other stack uses it
docker rmi tsi-dx-node:v0.5                         # the image you built
docker compose -p tsi-dx-node down -v               # only if you once ran a plain `docker compose up`
```

Check what is left with `docker ps -a --filter name=node-` and `docker volume ls | grep dx_v04`.

`06-negative-tests.sh` adds `Negative Test ...` contracts and applications on every run; level 2 is the way to clear them.

## Notes

- **State and secrets.** `.state/` (git-ignored) holds private keys and API secrets in plain files. This is for evaluation only; delete the directory to start over. If you delete it while keeping the nodes, step 2 issues new certificates and a new registry, but the nodes still trust the old signer until restarted; `./stack.sh reset` is the clean way.
- **Certificates.** The scripts create self-signed certificates with the node hostname as CN. Use your own CA in real deployments.
- **Hostnames.** The development transport keystore only covers `node-a-server-1`, `node-b-server-1` and `localhost`. Using other hostnames makes the TLS connection fail with `Trust Denied`; regenerate the keystore SANs if you change them.
- **Real responders.** To see a real answer in step 5, run an HTTP service that accepts a JSON `POST` and returns a JSON object, reachable from Node B, and pass its URL as `SYNC_RESPONDER_URL` before step 3. Contracts are found by name, so remove the existing sync contract (or use fresh nodes) for the new URL to take effect.
