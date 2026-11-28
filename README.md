# TSI DX Node

**A peer-to-peer node for governed data exchange between organisations.**

TSI DX Node is open source. It eliminates the need for centralized intermediaries by allowing direct, secure, and governed data flows between independent nodes. Every exchange runs under a contract the receiver defines and both ends enforce.

For a high-level functional overview and the rationale behind this architecture, read our [soft launch post](https://techadvisory.substack.com/p/tsi-dx-node-open-source-b2b-data).

## Why TSI DX Node

When two organisations exchange data (a lender and a loan service provider, a bank and a fintech, a clinic and a lab) the data usually moves through a shared platform, a bespoke API or a file drop, and nobody can answer afterwards: what exactly was sent, in what form, to whom, under what agreement, and was it allowed?

With TSI DX Node each organisation runs its own node. The two nodes agree a **data contract**, which the receiver writes: what fields are accepted and which personal data must be masked or hashed before it leaves. Both nodes enforce it, and both keep the evidence. Nothing sits in the middle, and your data stays on your own infrastructure.

Version 0.4 makes the node the **reference runtime for an open DPDP interoperability specification**. Each node has one fixed role (consent manager, data fiduciary or data processor) and trusts only the nodes listed in a **signed registry**. A consent manager carries consent and never data: the node refuses to let a CM hold a data contract, and refuses calls the role policy does not allow, at both ends. Data messages carry an opaque subject token and the consent basis, never the person's handle. The node never judges whether a consent is valid or whether data may be processed; that stays with the receiving application. A passing run shows the protocol behaved as specified, not that data was erased.

> **0.4 is a clean break from 0.3.** There is no upgrade path and no 0.3/0.4 interoperability. The partnership handshake, the unsigned bootstrap calls and the CEF consent channel are removed. See the [Changelog](CHANGELOG.md).

## Key Features

- **Contracts the receiver defines.** The organisation that receives the data states the schema and the anonymisation rules. Senders are invited to take part and do not write the terms.
- **Enforced at both ends.** The sender validates and anonymises at source, so raw personal data does not leave. The receiver checks again against its own copy of the contract and never trusts the sender's word.
- **Batch and real-time.** Push governed packages for loan files and reconciliations, or make governed request/response calls for eligibility, KYC and OTP checks.
- **Trust from a signed registry, and a role lock.** No handshake and no manual partners. A node, and the role it may play, exists only if the registry says so; a suspension takes effect on the next refresh, and an expired registry fails closed. See the [Registry and Profile Guide](docs/guides/registry-and-profile-guide.md).
- **Signed artefacts carried unchanged.** A library for JCS and JWS (EdDSA, ES256 only) and a built-in `DPDP-ARTEFACTS` contract that carries signed artefacts through governance without altering them. See the [Message Formats Guide](docs/guides/message-formats-guide.md).
- **Inbound delivery to the application.** Received packages are held as arrivals for the application to collect and acknowledge, with an optional signed webhook; a dead webhook loses nothing.
- **Replies are checked.** A sync reply is validated against the contract's response schema on both nodes.
- **Signed, replay-protected messages** between nodes, using identity keys each node already holds.
- **Reliable delivery.** Retry with backoff, duplicate suppression, ordered sequence numbers and a configurable retention period for stored payloads.
- **Evidence you can stand behind.** An immutable audit trail and a transfer log on both nodes, with the governed payload inspectable.

In short: governed, auditable exchange between organisations, without an intermediary.

## Functional Walkthrough

Setting up two nodes, a data contract, async and sync exchange, and the audit trail. **The recording shows the 0.3 flow** (partner handshake and consent channel); setup and trust are different in 0.4, see the Quick Start and the guides.

[Watch the functional walkthrough](https://youtu.be/dEHe4t-Cb-E)

## Quick Start

You need Docker with Docker Compose v2, and a terminal. The scripted route below takes two fresh nodes through setup, registry trust, a data contract, an async transfer with receiver-side collect, a sync call and about a hundred negative checks in a few minutes. It needs Maven and a local build, because 0.4 has no published image yet.

1. Clone the repository:
   ```bash
   git clone https://github.com/tsi-coop/tsi-dx-node.git tsi-dx-node-eval
   cd tsi-dx-node-eval
   ```
2. Build the image and start two nodes (Node A is a data fiduciary, Node B its processor; details in [Getting Started](#getting-started) below):
   ```bash
   mvn -q clean package -DskipTests && docker build -t tsi-dx-node:v0.4-dev .
   docker network create tsi-p2p-net      # once; ignore "already exists"
   cd examples/scripts && ./stack.sh up
   ```
3. Run the example scripts (needs `curl`, `jq`, `openssl`, `base64` and `mvn`):
   ```bash
   ./run-all.sh
   ```
4. Open Node A at <http://localhost:8082> and Node B at <http://localhost:8083>, sign in as `admin@example.org` with the example password from the scripts README, and look at **Registry**, **Data Contracts**, **Transfer Logs** (including **Arrivals**) and **API Keys**.

## Developer Guides

New here? Work down this table in order.

| Stage | I want to... | Go to |
|---|---|---|
| **1. Install** | Start two nodes on one machine and walk through the console | [Local Testing Guide](docs/guides/local-testing-guide.md) |
| | Run the whole exchange from scripts | [Example scripts](examples/scripts/README.md) |
| **2. Understand** | See how it fits together and why | [Architecture](docs/design/architecture.md) |
| | Choose between batch and real-time | [Two Exchange Lanes](#two-exchange-lanes) |
| **3. Integrate** | Send governed packages from my application | [Asynchronous Integration Guide](docs/guides/asynchronous-integration-guide.md) |
| | Make real-time governed calls | [Synchronous Integration Guide](docs/guides/synchronous-integration-guide.md) |
| **4. Trust and messages** | Configure the registry, trust root and profile; understand roles | [Registry and Profile Guide](docs/guides/registry-and-profile-guide.md) |
| | Build to the message shapes and error codes | [Message Formats Guide](docs/guides/message-formats-guide.md) |
| **5. Production** | Set the setup token and JWT secret, and review the deployment checklist | [Security Hardening Guide](docs/guides/security-hardening-guide.md) |
| **Reference** | See what changed and how to upgrade | [Changelog](CHANGELOG.md) |

## Two Exchange Lanes

Every exchange is either batch or real time. Choose per contract.

Every exchange runs under a receiver-authored data contract with the same signed-message transport, L1 structural validation, L2 PII anonymization and immutable audit trail. What differs is the delivery lane, chosen per contract:

| | Async lane (batch) | Sync lane (real-time) |
|---|---|---|
| Contract `interaction_type` | `async` | `sync` |
| Pattern | Push a governed package; track by transfer ID | Request in, governed response out, on one held connection |
| Replay protection | Sequence number + message timestamp | Single-use nonce |
| Evidence | Transfer log + forensic mirror on both nodes | Per-call sync audit log on both nodes |
| Use for | Loan files, repayments, reconciliations, bulk PII | Eligibility, KYC validation, OTP, balance, credit decision |

The real-time lane is synchronous request/response between two nodes: the calling application invokes `execute_sync_request` on its own node, the node governs the payload, calls the partner node, which forwards it to an internal responder service and returns a governed response - all within a per-contract timeout (default 10 s). It includes a circuit breaker per partner and is not a streaming or pub/sub channel. See the [Architecture](docs/design/architecture.md) for the design, and the [Synchronous](docs/guides/synchronous-integration-guide.md) and [Asynchronous](docs/guides/asynchronous-integration-guide.md) integration guides for the API, error behaviour and limits of each.

## Getting Started

The Quick Start above in full: prerequisites, the setup token, and what each command does.

### 1. Prerequisites

- Docker with Docker Compose v2 (the node runs in containers)
- JDK 17 and Maven, to build the 0.4 image and run the unit tests (`mvn test`; the first run downloads an embedded Postgres)
- `curl`, `jq`, `openssl` and `base64` on the host, for the example scripts
- Free host ports `8082`, `8083`, `8443`, `9443`, `5434` and `5435` (the two local nodes and their databases)

### 2. Set the setup token

First-time node setup (creating the node identity and the first administrator) is refused unless the request carries the value of `TSI_DX_NODE_BOOTSTRAP_TOKEN`. There is no built-in default. The repository ships development values in `.env.node-a` and `.env.node-b` (`dev-node-a-setup-token`, `dev-node-b-setup-token`), which is what the example scripts use, so a local trial needs no change.

For any node beyond a local trial, generate a different token per node and keep it out of version control. Each node reads its own `--env-file`:

```bash
sed -i "s/^TSI_DX_NODE_BOOTSTRAP_TOKEN=.*/TSI_DX_NODE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)/" .env.node-a
sed -i "s/^TSI_DX_NODE_BOOTSTRAP_TOKEN=.*/TSI_DX_NODE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)/" .env.node-b
# the example scripts must then be told the new values:
export SETUP_TOKEN_A=<value from .env.node-a> SETUP_TOKEN_B=<value from .env.node-b>
```

(For a single node started with a plain `docker compose up`, put the line in `.env` instead.) You enter that value in the **Setup Token** field of `/init.html` when you initialise the node, or pass it as `setup_token` to `registeradmin`. Once the node is initialised the token is no longer needed and can be removed from the environment; setup is then refused until it is set again. See the [Security Hardening Guide](docs/guides/security-hardening-guide.md).

### 3. Start two nodes

From the repository root, build the image from your checkout and start the stack:

```bash
mvn -q clean package -DskipTests && docker build -t tsi-dx-node:v0.4-dev .
docker network create tsi-p2p-net      # once; ignore "already exists"
cd examples/scripts && ./stack.sh up
```

`stack.sh` starts both nodes with their own databases and a mock responder, in **test mode**, and mounts the registry directory they read. Node A is on `http://localhost:8082` and Node B on `http://localhost:8083`. The nodes start before a registry exists and wait for it; the scripts create one for the local run. `./stack.sh down` stops them and keeps the data; `./stack.sh reset` also deletes their 0.4 volumes. Use a new volume, never a 0.3 one: a 0.3 database cannot be upgraded.

### 4. Run the exchange

Either run the [example scripts](examples/scripts/README.md), which take two fresh nodes through setup, identity and registry, data contracts, an async transfer, a sync call and the negative checks:

```bash
./run-all.sh
```

or follow the [**Local Testing Guide**](docs/guides/local-testing-guide.md) step by step through the console (use the setup token from step 2 on the setup page).

## Use Cases

Real-world scenarios showing how TSI DX Node solves data exchange challenges across industries.

| Use Case | Description |
|----------|-------------|
| [LSP-Lender Data Exchange](usecases/lsp-bank-data-exchange.md) | How a loan service provider (LSP) and a bank use TSI DX Node to govern origination and servicing data across the loan lifecycle - lead intake, application, underwriting, booking, disbursement, and repayment. |

## White-label name

Set `TSI_DX_NODE_BRAND_NAME` to show your own name in place of "TSI DX Node" throughout the console: login and setup pages, sidebar, headings, page titles and the tour.

```bash
TSI_DX_NODE_BRAND_NAME="Acme Consent and Data Exchange Services" docker compose up -d
```

There is no length limit. The name is escaped into the page, and a long one wraps and is set smaller in the sidebar so the layout holds. The only refusal is a control character (a line break or tab), which stops the node at start. Unset or blank keeps the default and the node serves pages unchanged. Only the displayed name changes: the node id, the registry entry and the certificate organisation are not affected, and the "Direct Exchange" tagline stays.

## Known Limits (0.4)

- **One node process per database.** Nothing coordinates two processes on one database. Run one instance per node.
- **Per-process ordering and breaker state.** Transfer ordering, circuit-breaker state, the artefact replay cache and registry refresh events are kept in the process's memory and start empty after a restart. Ordering is not guaranteed across retries.
- **No streaming.** A message is sent and received whole.
- **Whole async package in memory.** An async package, including an artefact bundle, is held in memory while it is processed, which bounds its practical size.
- **CSV data contracts are not checked** for the basis reference and handle rules (the spec defines them for JSON only); CSV behaves as in 0.3.
- **Keys are plain PEM in the database** until C13 (keys encrypted at rest, mTLS at the connector). Place the node behind a TLS terminator and protect the database.
- **Audit export is provisional** (`0.4-provisional`) until the spec's trace schema is supplied. It carries no payloads.
- **Chain and receipt verification** (`artefact/ChainVerifier`) covers signatures, the event and receipt chains and the PCA window, not full schema validation or the rights, sharing and lifecycle packs.
- **Not built yet:** auto-accept of approved templates, routing of a retired node to its successor (spec decision D8), a registry refresh on an unknown artefact `kid`.
- **No upgrade from 0.3.** Use a new database. Migrations run only on a fresh volume; a database from earlier 0.4 development needs the newer `db/*.sql` files applied by hand.
- **The console has no UI tests.** A manual checklist is in the [hand-back note](docs/handback/HANDBACK.md).

## Security

### Responder authentication

A sync contract's `sync_responder_url` is called by the receiving node. So that anything else that can reach that URL is refused, the node signs every forwarded call with a per-contract shared secret:

- The secret is generated by the node when the sync contract is created (32 random bytes, hex) and returned **once** in the `create_contract` reply as `sync_responder_secret`. It is kept on the receiving node only, never sent to participants, and not shown by `get_contract` or `list_contracts` (they show `sync_responder_auth: true`). `rotate_responder_secret` (admin, receiver only) replaces it and returns the new one once; calls signed with the new secret are refused by a responder still on the old one, so update the responder at once. Contracts created before this feature have no secret and are called unsigned.
- Each call carries `X-DX-Contract-Id`, `X-DX-Timestamp` (milliseconds since the epoch) and `X-DX-Signature: v1=<hex>`, where the signature is `HMAC-SHA256(secret, "v1\n" + contract_id + "\n" + timestamp + "\n" + hex(SHA-256(body)))` and the body is the exact bytes of the request.
- The responder must recompute the signature, compare it in constant time, check the contract id is the one it serves, and refuse the call with `401` if the signature is missing or wrong or the timestamp is more than 5 minutes from its own clock. A captured call therefore cannot be altered, reused for another contract, or replayed after 5 minutes. (Inside the window an exact replay is possible; a responder that must prevent that should remember recent signatures.)
- `test/mock_responder.py` (`/secure?secret=...`) is a working reference; `examples/scripts/09-responder-auth.sh` shows the refusals. Network placement still applies as a second layer. mTLS to the responder is planned (C13).

Set `TSI_DX_NODE_BOOTSTRAP_TOKEN` and a unique `TSI_DX_NODE_JWT_SECRET` before exposing a node; first-time setup is refused without the token. See [Security Hardening Guide](docs/guides/security-hardening-guide.md) and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

The hand-back note (build and run, gate state, manual console checklist) is [docs/handback/HANDBACK.md](docs/handback/HANDBACK.md), with the per-test [test report](docs/handback/test-report.md).

## License & Contributions

This project is fully open-source and distributed under the **Apache 2.0 License**. You are completely free to fork, modify, and customize the codebase to fit your specific technical or enterprise needs without any restriction.

### Contributing Back to the Main Project
If you have built an optimization, bug fix, or feature extension that you believe would add value to the core platform, we would love to review it. To ensure the main repository remains highly stable and securely managed, direct commits to the `main` branch are restricted.

If you wish to give back your changes to the project, please follow this process:

* **Email the Repository Owner:** Send a brief summary of your modifications and a link to your code branch directly to **admin@tsicoop.org**.

Every contribution is manually evaluated for architectural alignment, readability, and long-term maintenance impact before integration. Thank you for respecting this workflow and helping us maintain a clean, resilient core!
