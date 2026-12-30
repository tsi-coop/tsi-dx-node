# TSI DX Node

An open-source node that lets organisations exchange data directly, under agreed contracts.

Each organisation runs its own node. No central server holds the data: a signed registry only says who is taking part. The node handles trust, delivery and evidence, and a protocol pack adds the rules of a particular network.

Two packs are built in. [The demo pack](#the-demo-pack) is a plain partner-to-partner protocol for demonstrations with synthetic data, and is the default. [The DPDP pack](#the-dpdp-pack) is for consent and data exchange under India's data protection law; a node uses it when `TSI_DX_NODE_PROTOCOL=dpdp` is set before first setup.

## The problem

Two organisations exchange data. It usually moves through a shared platform, a bespoke API or a file drop. Afterwards nobody can say what was sent, to whom, under what agreement, and whether it was allowed.

Plain HTTPS and JSON define a message format. They leave every participant to build its own signature checks, replay protection, personal-data guards and audit. DX Node provides these in one place. An organisation can put it in front of an existing system.

## The node

A node sits between an organisation's application and the network. It does the shared work:

- It checks who a message is from, and that the sender is allowed to send it.
- It validates the message against its contract and masks personal data before it leaves.
- It signs what goes out and verifies what comes in.
- It retries delivery, ignores duplicates and keeps an audit record.

The application still makes every business decision. The node does not judge whether the data should be shared or how it is used.

## Core and packs

| | Core | Protocol pack |
|---|---|---|
| Trust | Signed registry, pinned signer, expiry, status on every call | Registry type, extra fields and their rules |
| Who may call whom | Enforces the answer on contract, invitation, send and receive | Roles and the call policy |
| Contracts | Receiver-authored schemas, masking, invitations | Which roles may create or accept them |
| Messages | Signatures, replay protection, delivery, audit | Message shapes, extra checks and error codes |

A node with no pack refuses every call from another node. Packs are built into the image and are not loaded at run time. A node chooses one with `TSI_DX_NODE_PROTOCOL` at first setup and keeps it for good; the two do not interoperate.

The features below belong to the core and apply with either pack.

## Key features

- Trust from a signed registry. There is no handshake and no manual partner list. A node exists only if the signed registry says so. The node verifies each snapshot and fails closed when it expires. A suspension takes effect on the next refresh.
- Contracts the receiver defines. The receiver states the schema and the anonymisation rules. Senders are invited and do not write the terms.
- Enforced at both ends. The sender validates and anonymises at source, so the fields the contract names do not leave in the clear, however deeply they are nested. The receiver checks again against its own copy of the contract.
- Signed, replay-protected messages between nodes, using identity keys each node already holds (EC P-256).
- Reliable delivery. Configurable retry with backoff, duplicate suppression, ordered sequence numbers, and a visible final failure with resend. A circuit breaker per partner and service.
- Inbound delivery to the application. Received packages are held as arrivals for the application to collect and acknowledge, with an optional signed webhook. A dead webhook loses nothing.
- Replies are checked. A sync reply is validated against the contract's response schema on both nodes.
- Trace and time budget. A trace id and the remaining time budget pass across nested sync calls and appear in both nodes' audit records.
- Evidence you can stand behind. An audit trail and a transfer log on both nodes, with the governed payload inspectable, and an audit export.
- Test mode and production mode. Test mode accepts synthetic keys only and shows a banner on every console page. A node refuses a registry from the other environment.
- White-label console. Show your own name in place of "TSI DX Node" (see below).

## Two lanes

Every exchange runs under a contract, with the same signed-message transport, structural validation (L1), PII anonymisation (L2) and audit. The delivery lane differs.

| | Async lane | Sync lane |
|---|---|---|
| Contract `interaction_type` | `async` | `sync` |
| Pattern | Push a governed package, track it by transfer id | Request in, governed reply out, on one held connection |
| Replay protection | Sequence number and message timestamp | Single-use nonce |
| Evidence | Transfer log and forensic mirror on both nodes | Per-call sync audit log on both nodes |
| Use for | Decisions that wait on a person, bulk data, receipts | A caller that needs an answer now |

A sync service is answered by an internal responder, which the node forwards the call to. The node that hosts the service holds the responder's address; it is never sent to partners. See the [Synchronous Integration Guide](docs/guides/synchronous-integration-guide.md) and the [Asynchronous Integration Guide](docs/guides/asynchronous-integration-guide.md).

## See it work

| To see | Run | Pack |
|---|---|---|
| Organisations exchanging records, on one machine or each on its own | [Partner demo](examples/demo/README.md) | Demo |
| A fiduciary and its processor, through contracts, both lanes and the refusals | [Example scripts](examples/scripts/README.md), or [Quick Start](#quick-start) | DPDP |

## The demo pack

The demo protocol has one role, `PARTNER`. Any listed, active partner may call any other, contracts are agreed by invitation with plain JSON Schema, and a message is the record itself. The core's signature, registry, contract and replay checks all apply. Its registry is its own type and is not accepted by a DPDP node, nor the reverse.

The [partner demo](examples/demo/README.md) has three examples:

| Demo | Who takes part |
|---|---|
| [Loan approvals](examples/demo/feeds/loan-approval/README.md) | A bank and its fintechs |
| [Background verification](examples/demo/feeds/background-verification/README.md) | An employer and verifiers |
| [Cyber assurance](examples/demo/feeds/cyber-assurance/README.md) | A vendor and its client banks |

It is for demonstrations with synthetic data, not for real use.

## The DPDP pack

The [DPDP Consent Managers: A Proposed Interoperability Protocol](https://github.com/tsi-coop/dpdp-interop-spec) specification defines a network of consent managers, fiduciaries and processors. DX Node with this pack is its reference implementation, one node built to it, and it will be held to the same conformance tests as any other. No node is claimed to conform yet, and the known gaps are listed in the specification repository. Anyone may build a node to the specification. TSI Coop builds both the specification and this node, so weigh the node accordingly: the specification, not the node, defines compatibility.

- One role per node, locked. A node is a Consent Manager (CM), a Data Fiduciary (DF) or a Data Processor (DP). The role is chosen at setup and the database refuses any later change.
- Role lock. A policy decides who may call whom, from registry entries only. A refusal is `ERR_ROLE_NOT_PERMITTED`.
- A CM carries consent, never data. A CM cannot create, host or accept a data contract, and its schemas must be closed.
- A profile defines the services. The node derives each channel from a versioned profile and the registry. The consent request and the erasure directive are sync; the principal's decision, bulk data and receipts are async. The hosting node sets a service's responder with `set_profile_responder`. See the [Registry and Profile Guide](docs/guides/registry-and-profile-guide.md).
- Messages follow the specification's shapes. Data messages carry the consent basis and an opaque subject token, never the person's handle. See the [Message Formats Guide](docs/guides/message-formats-guide.md).
- Signed artefacts travel unchanged through the built-in `DPDP-ARTEFACTS` contract. The application holds the signing keys.

The pack implements the specification's Core. Its extension packs are not built yet. The node never judges whether a consent is valid or whether data may be processed. A passing run shows the protocol behaved as specified; it does not show that data was erased, and it does not certify compliance with the Act or Rules.

The specification repository has a four-node demo in `reference/`: a CM pair, a fiduciary and a processor run one principal's consent, withdrawal and erasure, and the specification's verifier checks the records offline. It needs this repository's `db/` folder and an image built from it.

> 0.4 was a clean break from 0.3. There is no upgrade path and no 0.3/0.4 interoperability. See the [Changelog](CHANGELOG.md).

## Quick Start

You need Docker with Docker Compose v2, and a terminal. 0.5 has no published image yet, so you also need JDK 17 and Maven for a local build.

1. Clone the repository:
   ```bash
   git clone https://github.com/tsi-coop/tsi-dx-node.git tsi-dx-node-eval
   cd tsi-dx-node-eval
   ```
2. Build the image and start two nodes. This example uses the DPDP pack: Node A is a data fiduciary and Node B its processor. It takes them through setup, a data contract, an async transfer, a sync call and about a hundred negative checks:
   ```bash
   mvn -q clean package -DskipTests && docker build -t tsi-dx-node .
   docker network create tsi-p2p-net      # once; ignore "already exists"
   cd examples/scripts && ./stack.sh up
   ```
3. Run the example scripts (needs `curl`, `jq`, `openssl`, `base64` and `mvn`):
   ```bash
   ./run-all.sh
   ```
4. Open Node A at <http://localhost:8082> and Node B at <http://localhost:8083>. Sign in as `admin@example.org` with the example password from the scripts README. Look at Registry, Data Contracts, Transfer Logs (including Arrivals) and API Keys.

`stack.sh` starts both nodes with their own databases and a mock responder, in test mode. The nodes start before a registry exists and wait for it, and the scripts create one for the local run. `./stack.sh down` stops them and keeps the data. `./stack.sh reset` also deletes their volumes. Use a new volume, never a 0.3 one.

Free host ports needed: `8082`, `8083`, `8443`, `9443`, `5434` and `5435`.

### The setup token

First-time setup (the node identity and the first administrator) is refused unless the request carries the value of `TSI_DX_NODE_BOOTSTRAP_TOKEN`. There is no default. The repository ships development values in `.env.node-a` and `.env.node-b`, which the example scripts use, so a local trial needs no change.

For anything beyond a local trial, generate a different token per node and keep it out of version control:

```bash
sed -i "s/^TSI_DX_NODE_BOOTSTRAP_TOKEN=.*/TSI_DX_NODE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)/" .env.node-a
sed -i "s/^TSI_DX_NODE_BOOTSTRAP_TOKEN=.*/TSI_DX_NODE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)/" .env.node-b
export SETUP_TOKEN_A=<value from .env.node-a> SETUP_TOKEN_B=<value from .env.node-b>   # for the example scripts
```

Enter the value in the Setup Token field of `/init.html`, or pass it as `setup_token` to `registeradmin`. Once the node is initialised the token can be removed.

## Settings

| Variable | Meaning |
|---|---|
| `TSI_DX_NODE_MODE` | Required. `test` or `production`. Must equal the registry snapshot's `environment`. |
| `TSI_DX_NODE_PROTOCOL` | `demo` (default) or `dpdp`. Stored at first setup and cannot be changed; a node set to another refuses to start. |
| `TSI_DX_NODE_PROTOCOL_VERSION` | Optional. The protocol's wire version; both protocols have `1.0` only. |
| `TSI_DX_NODE_REGISTRY_FILE` | Path to the signed registry snapshot (JWS). |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | Path to the JWKS file with the registry signer's public key. Only this key is trusted. |
| `TSI_DX_NODE_PROFILE_DIR` | Directory holding the profile. |
| `TSI_DX_NODE_REGISTRY_POLL_SECONDS` | How often to check whether a refresh is due. |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default) or `http`. `http` is accepted only in test mode. |
| `TSI_DX_NODE_BOOTSTRAP_TOKEN`, `TSI_DX_NODE_JWT_SECRET` | Set both before exposing a node. |
| `TSI_DX_NODE_BRAND_NAME` | Optional display name for the console. |

With the registry file, trust root and profile directory not all set, the node refuses every peer call. The [release notes](docs/release/RELEASE-NOTES.md) has the full list and the gate state.

## Developer Guides

| Stage | I want to... | Go to |
|---|---|---|
| 1. Install | Start two nodes and walk through the console | [Local Testing Guide](docs/guides/local-testing-guide.md) |
| | Run the whole exchange from scripts | [Example scripts](examples/scripts/README.md) |
| | Show an exchange between partner organisations | [Partner demo](examples/demo/README.md) |
| 2. Understand | See how it fits together and why | [Architecture](docs/design/architecture.md) |
| 3. Integrate | Send governed packages from my application | [Asynchronous Integration Guide](docs/guides/asynchronous-integration-guide.md) |
| | Make real-time governed calls | [Synchronous Integration Guide](docs/guides/synchronous-integration-guide.md) |
| 4. Trust and messages | Configure the registry, trust root and profile | [Registry and Profile Guide](docs/guides/registry-and-profile-guide.md) |
| | Build to the message shapes and error codes | [Message Formats Guide](docs/guides/message-formats-guide.md) |
| 5. Production | Review the deployment checklist | [Security Hardening Guide](docs/guides/security-hardening-guide.md) |
| Reference | See what changed | [Changelog](CHANGELOG.md) |

## Source layout

`core/` is the protocol-neutral node, `pack/dpdp/` the DPDP rules, `pack/demo/` the demo protocol, and `app/` assembles them into `target/tsi_dx_node.war`. Tests that need the pack are in `test/`; the core's own are in `core/test/`.

## White-label name

Set `TSI_DX_NODE_BRAND_NAME` to show your own name in place of "TSI DX Node" throughout the console: login and setup pages, sidebar, headings, page titles and the tour.

```bash
TSI_DX_NODE_BRAND_NAME="Acme Consent and Data Exchange Services" docker compose up -d
```

There is no length limit. The name is escaped, and a long one wraps and is set smaller in the sidebar. A control character stops the node at start. Only the displayed name changes. The node id, the registry entry and the certificate organisation are not affected.

## Known Limits (0.5)

- One node process per database. Nothing coordinates two processes on one database.
- Per-process state. Transfer ordering, circuit-breaker state, the artefact replay cache and registry refresh events are kept in memory and start empty after a restart. Ordering is not guaranteed across retries.
- No streaming. A message is sent and received whole. An async package is held in memory while it is processed, which bounds its size.
- Keys are plain PEM in the database until C13 (encryption at rest). Protect the database.
- Production mode uses [mutual TLS](docs/guides/security-hardening-guide.md#mutual-tls-in-production) between nodes, so nothing between them may end TLS. A port forward or a TCP pass-through load balancer is fine. The HTTPS port serves node-to-node calls only.
- The registry source is a file. There is no refresh over HTTP yet.
- No upgrade path. Use a new database. Migrations run only on a fresh volume, and moving a 0.4 node to 0.5 has not been tested.
- Masking matches field names. A `pii` rule applies to every field of its name, personal or not. In CSV it applies to columns, and quoted values that hold a comma are not handled.
- Two protocols: `dpdp` and `demo`. The demo protocol is for demonstrations with synthetic data.
- The console has no UI tests. A manual checklist is in the [release notes](docs/release/RELEASE-NOTES.md).

In the DPDP pack:

- The extension packs are not built. Share artefacts are not implemented. `ChainVerifier` covers signatures, the event and receipt chains and the PCA window, not full schema validation.
- Nodes do not sign artefacts. The application holds the key the registry lists. The node has no signing API.
- Audit export is provisional (`0.4-provisional`) until the specification's trace schema is supplied. It carries no payloads.
- CSV data contracts are not checked for the basis reference and handle rules. The specification defines them for JSON only.
- Not built yet: auto-accept of approved templates, routing of a retired node to its successor (decision D8), and a registry refresh on an unknown artefact `kid`.

## Security

### Responder authentication

The receiving node calls a sync contract's `sync_responder_url`. So that anything else that can reach that URL is refused, the node signs every forwarded call with a per-contract shared secret.

- The secret. The node generates it (32 random bytes, hex) and returns it once: in the `create_contract` reply, or, for a service from the profile, in the first `set_profile_responder` reply. It stays on the receiving node and is never sent to participants. `rotate_responder_secret` replaces it and returns the new one once. A responder still on the old secret refuses the calls, so update it at once.
- The headers. Each call carries `X-DX-Contract-Id`, `X-DX-Timestamp` (milliseconds since the epoch) and `X-DX-Signature: v1=<hex>`. The signature is `HMAC-SHA256(secret, "v1\n" + contract_id + "\n" + timestamp + "\n" + hex(SHA-256(body)))` over the exact bytes of the request body. The call also carries `X-DX-Caller-Node-Id`, the verified partner that made it, and `X-DX-Trace-Id` and `X-DX-Deadline-Ms`. These three are not covered by the signature.
- What the responder does. Recompute the signature and compare it in constant time. Check the contract id is the one it serves. Refuse with `401` if the signature is missing or wrong, or the timestamp is more than five minutes from its own clock. A captured call cannot be altered or reused for another contract. An exact replay inside the window is possible, so a responder that must prevent it should remember recent signatures.
- Reference code. `test/mock_responder.py` (`/secure?secret=...`) and `examples/scripts/09-responder-auth.sh`. Network placement still applies as a second layer.

Set `TSI_DX_NODE_BOOTSTRAP_TOKEN` and a unique `TSI_DX_NODE_JWT_SECRET` before exposing a node. See the [Security Hardening Guide](docs/guides/security-hardening-guide.md) and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License & Contributions

Apache 2.0. The specification is licensed separately in its own repository. You are free to fork, modify and customise the code.

Direct commits to `main` are restricted. To give a change back, email a short summary and a link to your branch to admin@tsicoop.org. Every contribution is reviewed for architectural alignment, readability and long-term maintenance before integration.
