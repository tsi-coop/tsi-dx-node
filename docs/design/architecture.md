# TSI DX Node: Architecture

How TSI DX Node is built and why. This is the single design reference; how-to material (setup, API calls, deployment, testing) lives in [guides](../guides/).

| Section | Covers |
|---|---|
| [1. Purpose and principles](#1-purpose-and-principles) | What the node is for, the rules the design follows |
| [2. System overview](#2-system-overview) | Core and packs, components, ports, deployment unit |
| [3. Trust and security model](#3-trust-and-security-model) | Roles, the signed registry, peer signatures, the role lock, who can call what |
| [4. Contract model](#4-contract-model) | Receiver-authored contracts, participants, lifecycle |
| [5. Governance](#5-governance) | L1 validation, L2 anonymisation, enforcement on both nodes |
| [6. Asynchronous lane](#6-asynchronous-lane) | Staged, sequenced, retried package delivery |
| [7. Synchronous lane](#7-synchronous-lane) | Real-time governed request/response |
| [8. Choosing a lane](#8-choosing-a-lane) | Side-by-side comparison |
| [9. Data model](#9-data-model) | Tables and what each holds |
| [10. Audit and evidence](#10-audit-and-evidence) | What is recorded and where |
| [11. Operations](#11-operations) | Background jobs, retention, configuration |
| [12. Design decisions](#12-design-decisions) | Why it is shaped this way, and how it got here |
| [13. Limits and known gaps](#13-limits-and-known-gaps) | Stated plainly |
| [14. Code map](#14-code-map) | Where each concern lives |
| [15. Profile, messages and artefacts](#15-profile-messages-and-artefacts) | DPDP: profile contracts, the envelope and data-leg message, `DPDP-ARTEFACTS`, inbound delivery |

---

## 1. Purpose and principles

### The problem

Two organisations exchange data. It usually moves through a shared platform, a bespoke API or a file drop. Afterwards nobody can say what was sent, to whom, under what agreement, and whether it was allowed.

Plain HTTPS and JSON define a message format. They leave every participant to build its own signature checks, replay protection, personal-data guards and audit. DX Node provides these in one place. An organisation can put it in front of an existing system.

### The node

A node sits between an organisation's application and the network. It does the shared work:

- It checks who a message is from, and that the sender is allowed to send it.
- It validates the message against its contract and masks personal data before it leaves.
- It signs what goes out and verifies what comes in.
- It retries delivery, ignores duplicates and keeps an audit record.

The application still makes every business decision. The node does not judge whether the data should be shared or how it is used.

### Principles

TSI DX Node is an open-source node for peer-to-peer, governed data exchange between independent organisations. Each organisation runs its own node. Nodes exchange data directly, with no central intermediary, under a data contract that both sides can inspect and that the node enforces.

Principles the rest of the design follows:

1. The receiver is the contract authority. The node that owns the destination or the service defines the contract (schema, anonymisation rules, who may take part). Senders and callers are invited participants and do not author terms.
2. Governance on the wire, not in application code. Structure (L1) and PII handling (L2) are enforced by the nodes on every exchange, on both ends. A node never takes the other side's word that data was governed.
3. Every peer is authenticated per message, and trusted only through the registry. A request between nodes is signed with the sender's identity key and checked against the key the signed registry lists for that node. A node the registry does not list, or lists as suspended, is refused. There is no other way to become a partner.
4. Two lanes, one foundation. Batch (async) and real-time (sync) exchange share partners, contracts, governance and audit; only delivery differs.
5. Evidence on both nodes. Each exchange leaves a record on the sender and on the receiver, in already-governed form.
6. Sovereign by default. Payloads and keys stay on the node's own infrastructure; the only thing that crosses to a partner is the governed payload.
7. Roles are fixed, and in the DPDP pack a consent manager carries consent and never data. Every node has one role, chosen once. A DPDP node is a CM, DF or DP. The node refuses to let a CM create, host or accept a data contract, and refuses calls the role policy does not allow, at both ends.
8. The node never judges consent or any other business question. It checks that messages have the right shape and come from the right party. Whether a consent is valid, and whether data may be processed, stays with the receiving application.

## 2. System overview

### 2.1 Core and protocol packs

The node is a protocol-neutral core and a protocol pack that adds the rules of one network. Packs are compiled into the image; a node chooses one with `TSI_DX_NODE_PROTOCOL` at first setup, stores it, and refuses to start if set to another (`db/10_protocol.sql`). The core asks the pack through one interface (`protocol/ProtocolPack`). Nothing the pack answers is consulted by the signature, registry or replay checks, so a pack cannot switch them off.

What the core does and what a pack adds:

| | Core | Protocol pack |
|---|---|---|
| Trust | Signed registry, pinned signer, expiry, status on every call | Registry type, extra fields and their rules |
| Who may call whom | Enforces the answer on contract, invitation, send and receive | Roles and the call policy |
| Contracts | Receiver-authored schemas, masking, invitations | Which roles may create or accept them |
| Messages | Signatures, replay protection, delivery, audit | Message shapes, extra checks and error codes |

A node with no pack refuses every call from another node.

The two built-in packs:

| | `dpdp` | `demo` (default) |
|---|---|---|
| Roles | CM, DF, DP | `PARTNER` only |
| Who may call whom | The role policy (§3.4) | Any listed, active partner |
| Registry | `dpdp-registry+jwt`, with role-specific fields | `demo-registry+jwt`, common node fields only |
| Service profiles | Yes (§15) | None |
| Data message | Data-leg message (§15.2) | The record itself |

Sections 3 to 13 describe the core unless they name the DPDP pack. §3.4 and §15.1 to §15.3 are about DPDP. The demo pack is for demonstrations with synthetic data.

### 2.2 Components

```
        Client API                                   Admin console
  (applications push / call)                (contracts, partners, transfers, users)
  API key + secret, per-contract            JWT session cookie, role-based
              │                                          │
              ▼                                          ▼
   ┌─────────────────────────────────────────────────────────────────┐
   │ SHARED FOUNDATION                                               │
   │  Signed registry · fixed node role · Peer message signatures    │
   │  Receiver-authored contracts · L1 validation · L2 anonymisation │
   │  Audit log                                                      │
   └─────────────────────────────────────────────────────────────────┘
              │                                          │
              ▼                                          ▼
     Async delivery (TransferEngine)          Sync delivery (SyncEngine)
     stage · govern · sequence · send         govern · call · verify · return
     retry · mirror                           circuit breaker · idempotency
              │                                          │
              └──────────────► PostgreSQL ◄──────────────┘
                              storage volume (payload files)
```

| Aspect | Detail |
|---|---|
| Runtime | Java 17 servlet application (Jetty), one WAR, packaged as a container image |
| Database | PostgreSQL; schema in `db/` (`01_init.sql` to `10_protocol.sql`), applied on first start |
| Ports | HTTP `8080` (console and Client API), HTTPS `8443` (node-to-node calls only; anything else gets `404`) |
| Storage | `TSI_EXPORT_PATH` (active storage path) for staged and received payload files; use a persistent volume |
| Entry points | `/api/client/dx` (applications), `/api/admin/*` (console and peer functions) |
| Deployment unit | One node process per database. Ordering, the circuit breaker and the request-id cache are per process |

## 3. Trust and security model

### 3.1 Identities

- Node identity. Each node has a node id, a public FQDN and an identity key pair with a certificate, generated and activated through the console. The private key never leaves the node. The transport identity key published in the registry is EC P-256.
- Node role. A demo node's only role is `PARTNER`. A DPDP node is a consent manager (CM), a data fiduciary (DF) or a data processor (DP). The role is chosen at first-time setup, has no default, and is immutable: the database refuses to change it or to delete the row and start again (`db/06_node_role.sql`). It is separate from the console's administrator roles.
- Partners come from the registry. There is no partnership handshake and no way to register a partner by hand. The `partners` table is a cache of the signed registry (see 3.2).
- Applications. Systems on the organisation's side authenticate to their own node with an API key and secret, scoped to the contracts bound to that application.
- Administrators. Console users authenticate with a password and receive a signed session token, held in an `HttpOnly`, `SameSite=Lax` cookie.

### 3.2 The registry: the only trust source

The registry is a signed JWS snapshot (`EdDSA` or `ES256`; `typ` set by the pack). A DPDP snapshot (`dpdp-registry+jwt`) listing lists every participant node. For each it gives: id, role, FQDN, status (`ACTIVE`, `RETIRING`, `SUSPENDED`, `REVOKED`, `RETIRED`), transport public key, artefact keys, supported profile versions, and for a CM its `cm_id` and domain, for a DF its `intermediary_cm_id` and declared processors. The signer's public key is pinned out of band, in a trust-root file; only that signer is accepted.

| Rule | Behaviour |
|---|---|
| Verification | Signature, `typ`, validity window (`iat <= now <= valid_until`, at most 24 hours), strictly increasing `seq` and `environment` matching the node's mode. Also unique ids, role-specific fields and references that resolve. Every CM must match its `entries[]` item. A snapshot that fails any rule is refused as a whole and the previous good one stays in use until its own `valid_until` |
| Fail closed | Past `valid_until` with no good replacement, every peer call is refused (`ERR_REGISTRY_EXPIRED`, mapped to `ERR_CM_NOT_REGISTERED`). A node with no usable registry, including just after a start, answers `503` so that the sender retries |
| At call time | Status is read from the cached snapshot on every call, so a `SUSPENDED` or `REVOKED` entry blocks the next call once a refresh has brought it in. No restart |
| Refresh | At least once in half the validity, and on demand (`refresh_registry`). Source is a file in this release |
| Role | The registry's role for a node is the only one trusted; a role a sender claims is never used, and a claim that disagrees is refused |
| Partners | After each accepted snapshot the `partners` table is rewritten from it: every other node is `Active` while `ACTIVE` or `RETIRING`, `Inactive` otherwise or when it disappears, with the key the registry publishes |
| Test and production | The node runs in `test` or `production` mode (`TSI_DX_NODE_MODE`, required). A snapshot for the other environment is refused |

Settings are in the [Registry and Profile Guide](../guides/registry-and-profile-guide.md). With no registry configured the node has no trust source and refuses every peer call.

### 3.3 Peer authentication: signed messages

Every node-to-node request carries `X-DX-NODE-ID`, `X-DX-TARGET-NODE-ID`, `X-DX-TIMESTAMP`, `X-DX-REQUEST-ID` and `X-DX-SIGNATURE`. The signature (SHA-256 with RSA, or ECDSA for EC keys) covers, joined by newlines: `DX-P2P-SIG-V1`, sender id, target id, function, timestamp, request id, and the SHA-256 of the body. The scheme is unchanged from 0.3, and the node binding carries no `DPDP-*` headers: the service name and pack are in the signed envelope in the body, so the body hash covers them.

The receiving node refuses with `401` when:

| Check | Why |
|---|---|
| Request is unsigned (no exceptions) | Anything else could be anyone. There is no unsigned bootstrap |
| Signer is not in the partner table, or is `Inactive` | Trust is explicit, and comes from the registry |
| Signature does not verify against the registered key | Impersonation |
| Timestamp more than 5 minutes off | Stale or pre-built requests |
| Request id already seen | A captured request cannot be replayed |
| Target is another node | A request for one node cannot be redirected to another |
| `sender_node_id` in the body differs from the signer | A valid partner cannot speak as another |

The header `X-DX-P2P-HANDSHAKE: DX-P2P-PROTOCOL-V1` is a fixed, public routing marker, not a credential: it only selects the peer-function allow-list below.

This is message-level authentication. In test mode it holds behind a TLS-terminating proxy.

Production mode adds mutual TLS. Both ends present the certificate of their transport key, and accept only the key the registry lists for the other node. The HTTPS port requires a client certificate, so a caller with none cannot connect. A listed key is checked during the handshake, and again on every peer request against the signer. The server side is a small Jetty class (`jetty-mtls`); the application hands it the key and the registry in memory.

### 3.4 The role lock (DPDP pack)

A demo node has no role lock: any listed, active partner may call any other. In the DPDP pack, the role policy says who may call whom, decided only from registry entries:

| Caller | May call | Never |
|---|---|---|
| CM | Other CMs; a fiduciary whose `intermediary_cm_id` is this CM's `cm_id` (its callback services) | A processor; a fiduciary of another CM |
| DF | Its own intermediary CM; any registered processor; another fiduciary only under a live share artefact | Another CM |
| DP | The fiduciaries that declare it | Any CM; another processor |

It is enforced at four points, each by its own guard and each tested on its own, so a flaw at one end is caught at the other:

| Point | Where | What is refused |
|---|---|---|
| Contract create | `DataContract` `create_contract` | A CM creating a data contract. A CM's service contract needs a closed schema |
| Invitation | `receive_contract_invitation`, `accept_contract`, `invite_node` | A CM hosting or accepting a data-contract invitation; inviting a node that is not routable or is a CM |
| Send | `TransferEngine`, `SyncEngine`, invitations (the caller) | Any call the policy does not allow, to a node the registry does not list as routable |
| Receive | the request filter, after the signature verifies | A verified signer whose registry role may not call this node |

A refusal carries `ERR_ROLE_NOT_PERMITTED`. A fiduciary calling another fiduciary without a live share artefact is `ERR_SHARE_NOT_CONSENTED` (share artefacts are not implemented yet, so it is always refused). A CM also applies a no-personal-data guard: its contract schemas must be closed (`additionalProperties: false` throughout) and a received body may hold only fields its schema names.

### 3.5 Who can call what

The filter in front of every `/api/admin/*` route admits a request only through one of two paths:

- Administrator: a valid session token (header or cookie). Console pages are gated server-side by a filter that redirects to login without a session. Token verification happens before any body is parsed, so unauthenticated callers cannot probe request schemas.
- Peer: the handshake header, a function on the route's allow-list, a valid signature, and a signer the receive guard accepts.

| Route | Peer functions (anything else needs an administrator) |
|---|---|
| `/api/admin/contracts` | `receive_contract_invitation`, `confirm_invitation`, `decline_invitation`, `notify_participant_suspended`, `notify_contract_suspended`, `receive_contract_update` |
| `/api/admin/transfers` | `receive_transfer_stream`, `receive_sync_request` |

There are no peer functions on `/api/admin/partners`: it is a read-only view of the registry. Both the `X-DX-FUNCTION` header and the body `_func` must name an allowed function, because handlers differ in which they honour.

### 3.6 Other controls

| Control | Behaviour |
|---|---|
| First-time setup | `registeradmin` requires the setup token (`TSI_DX_NODE_BOOTSTRAP_TOKEN`), compared in constant time, before touching the database; check-and-insert is serialisable, so two racing setups cannot both win |
| Signing key | `TSI_DX_NODE_JWT_SECRET` (32+ chars) has no built-in default; production refuses to start without it, development uses a random per-process key |
| File names | `file_name` must be a single plain name; separators, `..`, `:`, NUL and control characters are rejected, and the resolved path must stay inside the storage directory. Applied on every write and every read of a stored file |
| Directory listings | Disabled |
| Responders | The node signs each call to `sync_responder_url` with a per-contract secret (HMAC-SHA256 over contract id, timestamp and body; `X-DX-Signature`); the responder verifies it (C10). The secret is receiver-only, returned once at creation and rotatable. mTLS is planned (C13) |

Deployment settings and the checklist are in the [Security Hardening Guide](../guides/security-hardening-guide.md).

## 4. Contract model

### 4.1 Who creates and who takes part

Only the receiving node creates a contract, always from its own point of view; there is no "outgoing" direction. A contract is not bilateral: Node B can define one contract and invite Node A, Node C and Node D under the same schema and rules.

```
data_contracts
  contract_id            PK
  name
  receiver_node_id       the creating node
  interaction_type       async | sync
  schema_definition      JSON Schema (draft-07), or a CSV field list
  metadata               format, governance_rules, sync_responder_url, sync_timeout_ms, response_schema;
                         for profile contracts also system, profile_version, service, relationship, retry
  pii_fields             fields the contract treats as PII
  retention_policy_days  how long finished payloads are kept (NULL = keep)
  status                 Draft | Active | Suspended | Retired (profile contracts only)

contract_participants
  contract_id, node_id   PK → partners.node_id (invited sender)
  status                 Invited | Active | Rejected | Suspended
  invited_at
```

The authorised senders for a contract are its `contract_participants` rows with `status = Active`. The sender's copy of the contract is created by the invitation and carries everything it needs, except `sync_responder_url`, which is stripped because it is the receiver's internal address.

### 4.2 Lifecycle

```
Receiver creates contract (Draft)
   → invites one or more partners                  invite_node
   → invitation delivered over the peer channel    receive_contract_invitation
   → each partner accepts or rejects on its own    confirm_invitation / decline_invitation
   → accepted partners are Active participants
   → any Active participant may send or call
   → receiver may suspend one participant or the whole contract
                                                   notify_participant_suspended / notify_contract_suspended
```

Invitations are independent: Node C declining does not affect Node A, and further nodes can be invited at any time. Suspension is not reversible; a new contract is created instead.

### 4.3 Editing a contract

Only the receiving node can edit a contract, and only while it is `Draft` or `Active`.

| What | When it can change | Propagated to participants |
|---|---|---|
| Name, `retention_policy_days` | Draft or Active | Yes (`receive_contract_update`) |
| `sync_timeout_ms` (sync) | Draft or Active | Yes |
| `sync_responder_url` (sync) | Draft or Active | No: it is the receiver's internal address |
| `schema_definition`, anonymisation rules, `pii_fields` | Only while Draft and no partner has been invited | Not needed: frozen once invited |
| `interaction_type`, `format` | Never | n/a |

The terms are what participants agreed to, so they are frozen from the first invitation; changing them means a new contract. Peer notifications about a contract (`receive_contract_update`, `notify_*_suspended`) are accepted only from the node that owns it, and `confirm_invitation` / `decline_invitation` only from the invitee they name.

### 4.4 Two kinds of contract

| Kind | Created by | Terms | Editable |
|---|---|---|---|
| Data contract | The receiving node, through the console or `create_contract`; invited participants | Receiver-authored schema, PII rules, retention | As in 4.3 |
| Profile contract | The node itself, from the registry and the loaded profile (§15) | From the profile | Never: `metadata.system = true`, so the console and API refuse to edit, invite to or suspend it |

A DPDP CM has no data contracts (3.4). On a DPDP node data contracts carry data-leg messages (§15.2); on a demo node, the record itself. Profile contracts carry envelopes. A profile contract that a new profile version or registry change makes obsolete becomes `Retired` and its participants are suspended; a new version makes new contracts with new ids.

### 4.5 Authorisation

On the sender, the contract must be `Active`, of the right `interaction_type`, the local node an `Active` participant, and (for the Client API) the application bound to the contract. The receiver checks the same against its own copy. The contract must be Active, its `receiver_node_id` must be this node, the type must match the lane, and the signer must be an Active participant.

## 5. Governance

Two layers apply to every exchange, in both lanes.

| Layer | What it enforces | Contract fields |
|---|---|---|
| L1: structure | Payload validates against the contract schema (JSON Schema for `json`; exact header/field list for `csv`) | `schema_definition`, `metadata.format` |
| L2: PII | Named fields are anonymised: `MASK` (last four characters kept, `****1234`), `HASH` (SHA-256 hex), `TOKENIZE` (deterministic `[TOKEN:uuid]`), or `NONE` | `metadata.governance_rules.pii_anonymization` |

A rule names a field and applies to every field of that name in the record, at any depth, inside objects and lists. A field that shares the name but holds nothing personal is anonymised too, so name fields apart where that matters. `NONE` leaves a value as it is.

### 5.1 Both ends enforce, nothing is transformed twice

| Node | What it does |
|---|---|
| Sender / caller | Validates against the schema, then applies L2. This is data minimisation at source: raw PII does not leave the sender |
| Receiver | Validates the payload against its own copy of the contract (L1), and verifies every anonymised field is in its declared form (`MASK` matches `****xxxx`, `HASH` is 64 hex characters, `TOKENIZE` matches the token pattern). It does not transform the data again |

A payload that fails is refused with `400` and audited (`SECURITY_CONTRACT_VIOLATION` on the async lane), and nothing is stored or forwarded. Fields with an anonymisation rule are exempt from the schema's value rules (patterns, lengths) on the receiver, because by then they hold a mask, hash or token. They must still be present if the schema requires them.

For sync responses the roles reverse: the receiving node anonymises the responder's answer (it holds the data), and the calling node verifies it. Responses are not schema-validated, since a response has a different shape from a request; only the anonymisation rules apply.

## 6. Asynchronous lane

Moves a governed package from a sending node to a receiving node and tracks it to delivery. The sender does not wait for the receiver's business system; it hands the package to its own node.

### 6.1 Flow

```
 App / admin            Node A (sender)                         Node B (receiver)
      │ initiate_transfer     │                                         │
      ├──────────────────────▶│ contract Active, A an Active participant│
      │                       │ stage file; record transfer Pending     │
      │◀── transfer_id ───────┤                                         │
      │                       │ worker claims it: Processing            │
      │                       │ L1 validate + L2 anonymise (once)       │
      │                       │ lane lock: next sequence + timestamp    │
      │                       ├────────────────────────────────────────▶│ signature, participant
      │                       │   receive_transfer_stream (signed)      │ freshness, sequence
      │                       │                                         │ contract + L1 + L2 verify
      │                       │◀── 200 ─────────────────────────────────┤ store; status Received
      │                       │ status: Delivered                       │
```

1. Initiate. The request names a `contract_id`, a `file_name` and Base64 content. The receiver comes from the contract, never from the request. JSON contracts are parsed on arrival and refused with `400` if not JSON.
2. Stage and register. The file is written to the active storage path; a `data_transfers` row is created `Pending`; the `transfer_id` is returned immediately.
3. Claim. A worker (10 concurrent) claims the transfer with an atomic `Pending → Processing` update. A scheduler also sweeps for due `Pending` transfers every 30 seconds, so none is stranded by a restart and two workers never run the same transfer.
4. Govern once. L1 and L2 are applied and the governed bytes replace the staged file, so what the node retains is exactly what was sent. A marker on the row records that the file is governed, so a retry never transforms it again. A violation ends the transfer `Failed` with the reason; nothing is sent.
5. Sequence and send. Under a lock per `(contract, receiver)`, the next sequence number and a timestamp are allocated and the signed message is sent. The lock is held until the result is recorded, so numbers go out in order and cannot collide even when many transfers start at once.
6. Receive. The receiver verifies, in order: signature (§3.2); sender an Active participant. Next, that it does not already hold the transfer (duplicates are acknowledged, not stored again). Then: timestamp within 5 minutes, sequence higher than the last from that sender on that contract, and contract and payload (§5.1). Only then is the payload stored and the transfer recorded `Received`.
7. Complete. `2xx` marks the sender's transfer `Delivered`.

### 6.2 Status lifecycle

| Status | Where | Meaning |
|---|---|---|
| `Pending` | Sender | Staged and registered, waiting for a worker; also a transfer waiting for its next retry |
| `Processing` | Sender | Claimed; being governed and dispatched |
| `Delivered` | Sender | Receiver acknowledged with `2xx` |
| `Failed` | Sender | Governance violation, missing file, a `4xx` rejection from the peer, or retries exhausted; reason recorded |
| `Received` | Receiver | Verified and stored |

### 6.3 Replay protection

- Freshness: message timestamp within 5 minutes of the receiver's clock. Node clocks must be synchronised.
- Monotonic sequence: greater than the highest already received from that sender on that contract.
- Idempotent delivery: a transfer id the receiver already holds is acknowledged with `duplicate: true` and not stored again, so a retry after a lost answer is safe.
- Peer signature: timestamp window and single-use request id (§3.2) apply in addition.

Rejections return `403` (replay) or `401` (signature) and are audited at `CRITICAL` (`SECURITY_REPLAY_BLOCKED`, `SECURITY_UNAUTHORIZED_TRANSFER`).

### 6.4 Retry, final failure and resend

Transport failures (peer unreachable, `5xx`, `408`, `429`) put the transfer back to `Pending` and a poller (every 30 s) starts it again when it is due. How many tries and how long to wait is the contract's setting, `metadata.retry` (`attempts`, 1 to 50, and `schedule_seconds`, each 1 s to seven days, the last value repeating if the list is short). With none it is five tries waiting 30 s, 2 min, 8 min and 32 min, about 43 minutes, as in 0.3. The error message records which attempt failed. The setting is read from the sender's copy of the contract, so it travels in the invitation, and a profile contract takes it from the profile.

Governance errors and `4xx` refusals are not retried. Every final failure is a stored event (SD 6.9): the transfer is `Failed` with the reason, its attempt count is on the row, and a `TRANSFER_FAILED` audit event carries `attempts`, the reason and `final`. A `Failed` outgoing transfer can be resent (`resend_transfer`, or the console button): it returns to `Pending` with a fresh set of tries under the same transfer id. So a receiver that already stored it acknowledges the repeat instead of storing it twice. Only a `Failed`, outgoing transfer whose staged payload is still on the node can be resent, and the resend is audited as `TRANSFER_RESENT`. A retry never re-applies governance.

### 6.5 Retention

Each contract carries `retention_policy_days`. A maintenance job (hourly by default) deletes the payload file of every finished transfer older than that, sets `retention_status = Purged` and `purged_at`, and keeps the metadata row. `NULL` keeps payloads indefinitely; `0` purges at the next run. Administrators can trigger it with `run_maintenance`.

### 6.6 Payload size

The whole package is held in memory and sent as one Base64 JSON message. Limits are the node's heap and the receiving node's request handling; split very large datasets into several packages.

## 7. Synchronous lane

A governed request/response call between two nodes, answered within a timeout. "Real-time" here means synchronous request/response; it is not streaming, pub/sub or webhook push.

### 7.1 Flow

```
 Caller app     Node A                          Node B                         Responder service
     │ execute_sync_request                        │                                  │
     ├────────▶│ app authorised? contract Active   │                                  │
     │         │ and sync? L1 + L2 govern request  │                                  │
     │         │ idempotency key already done?     │                                  │
     │         │ circuit breaker closed? nonce     │                                  │
     │         ├──────────────────────────────────▶│ signature, participant           │
     │         │   receive_sync_request (signed)   │ claim nonce                      │
     │         │                                   │ L1 + L2 verify request           │
     │         │                                   ├─────────────────────────────────▶│
     │         │                                   │◀─────────────────────────────────┤
     │         │                                   │ L2 anonymise response; audit     │
     │         │◀──────────────────────────────────┤                                  │
     │◀────────┤ L2 verify response; audit         │                                  │
```

### 7.2 Behaviour

- The receiver owns the service. The contract carries the responder URL and the timeout; the caller never learns the URL.
- Responder contract. One `POST` with `Content-Type: application/json` and the governed request as body. It must return `2xx` and a JSON object within `sync_timeout_ms` (default 10 000 ms). Non-2xx becomes `502`, no answer in time `504`.
- Replay protection: a fresh nonce per call, claimed by a unique insert on the receiver; a repeat is `403`. Nonces are kept 24 hours past expiry; the signature's 5-minute window covers anything older.
- Idempotency: a call with an `idempotency_key` that already succeeded in the last 24 hours returns the recorded response with `idempotent_replay: true` and does not call the partner. The same key with a different request is `400`. Only `SUCCESS` is replayed; a failed call with the same key runs again.
- Circuit breaker (per partner and service): in memory on the calling node, one per (partner node, contract). After 5 consecutive failures of a service on a partner, calls to that service fail immediately (`503`, *Circuit open for service ... on partner ...*, with how long to wait); the partner's other services and the same service on other partners are not affected. After 60 s exactly one trial call is let through: success closes the breaker, failure opens it again for another 60 s. A failure is no answer (timeout, connection refused or reset) or a server error (`5xx`, `408`, `429`). An answer that refuses the request (`4xx`, a bad reply) means the service is up, so it does not count. Any answer resets the count. The Transfers screen (Sync tab) shows every breaker that has seen a failure with a Reset button, and the dashboard counts open circuits.
- Connection reuse: the calling node keeps one pooled HTTP client per partner.

### 7.3 Errors seen by the caller

| Situation | Result |
|---|---|
| Missing or invalid API key / secret | `401` |
| App not bound, contract not Active, or not `sync` | `403` |
| `contract_id` or `request_payload` missing | `400` |
| Request fails the schema | `400`, `Contract Violation: ...` |
| Same `idempotency_key`, different request | `400` |
| Circuit open for that service on that partner | `503`, immediately, no network call |
| Partner unreachable, timed out, or answered with a server error | error; audited and counted toward that service's breaker. A refusal (`4xx`) or a reply that breaks the contract is audited but does not count |

### 7.y Trace and deadline across nested calls (C9)

A piece of work that spans several calls carries one trace id and one time budget. Both travel in the node's own request body (covered by the peer signature), never in the protocol's message or a `DPDP-*` header. The trace id is copied onto every node's audit record (`sync_audit_log`, transfers, arrivals, the final-failure event), so it is the same on every hop on both nodes. The budget travels as the milliseconds remaining when a node sends, because nodes do not share a clock; each node turns what it receives into its own absolute deadline. A call's timeout is the smaller of the contract's timeout and what is left, less a 100 ms return margin, and with nothing left nothing is sent (`504 ERR_DEADLINE_EXCEEDED`, a node-only code).

The node tells the responder behind a contract the trace id and its budget in two internal headers (`X-DX-Trace-Id`, `X-DX-Deadline-Ms`). An application that makes a nested call through its own node passes them on as `trace_id` and `deadline_ms` on `execute_sync_request`. So a relay that waits or forwards on a timeout of its own cannot run past the original caller's deadline. Propagation is explicit because a node cannot know that a call made by an application belongs to the call that reached it. A call ended by the caller's deadline rather than by the contract's own timeout is not held against the service's circuit breaker.

### 7.x Replies are checked (C7)

The reply to a sync request is validated on both nodes against the response schema the contract declares in `metadata.response_schema`. The receiver checks its responder's raw reply before L2 changes anything; a reply outside the schema is refused with `502` and `ERR_INVALID_RESPONSE`. The caller checks again what it received, so it does not trust the receiver; there, the rules of fields the contract anonymises are lifted because L2 has already changed them. The check only reads the reply: a signed artefact in it passes unchanged. A contract with no response schema is not checked, and a schema the node cannot apply fails closed. A bad reply is a refusal, not an outage, so it does not count towards the circuit breaker.

On a profile contract the reply is an envelope like the request (§15.2) and carries the request's `correlation_id`. The check has two steps: a valid envelope tied to its request, then the whole reply against the response schema, which describes the envelope and constrains its body. A data contract's reply is not enveloped. `ERR_INVALID_RESPONSE` is a node-local code that maps to the standard `ERR_INVALID_REQUEST`.

## 8. Choosing a lane

Every exchange runs under a contract, with the same signed-message transport, structural validation (L1), PII anonymisation (L2) and audit. The delivery lane differs.

| | Async lane | Sync lane |
|---|---|---|
| Contract `interaction_type` | `async` | `sync` |
| Pattern | Push a governed package, track it by transfer id | Request in, governed reply out, on one held connection |
| Replay protection | Sequence number and message timestamp | Single-use nonce |
| Evidence | Transfer log and forensic mirror on both nodes | Per-call sync audit log on both nodes |
| Use for | Decisions that wait on a person, bulk data, receipts | A caller that needs an answer now |

A sync service is answered by an internal responder, which the node forwards the call to. The node that hosts the service holds the responder's address; it is never sent to partners. See the [Synchronous Integration Guide](../guides/synchronous-integration-guide.md) and the [Asynchronous Integration Guide](../guides/asynchronous-integration-guide.md).


| | Asynchronous | Synchronous |
|---|---|---|
| Caller waits | No: tracked by `transfer_id` | Yes: response in the same call |
| Payload | File or JSON document, any size the node can stage | Small JSON request and response |
| Governance applied | Sender, before dispatch; verified by receiver | Caller on request, receiver on response; each verified by the other |
| Replay protection | Sequence number + freshness window | Single-use nonce |
| Duplicate protection | Transfer id | Idempotency key |
| Failure handling | Retried, then `Failed` with reason | Immediate error; circuit breaker |
| Evidence | `data_transfers` + payload on both nodes | `sync_audit_log` on both nodes |
| Use for | Loan files, repayments, reconciliations, bulk PII | Eligibility, KYC validation, OTP, balance, decision |

Keep large or PII-heavy data on the async lane. Use sync only where something is waiting on the answer.

## 9. Data model

| Table | Holds |
|---|---|
| `node_config` | This node's id, protocol and role (both immutable), FQDN, port, storage paths |
| `node_certificates` | Identity key pair and certificate (one active) |
| `artefact_keys` | Artefact signing keys (EdDSA or ES256): private key, public JWK, `Active` or `Retired` (`db/09_node_keys.sql`) |
| `partners` | A cache of the signed registry: every other node, its FQDN, transport public key and `Active`/`Inactive` status. Never edited by hand |
| `data_contracts` | Data and profile contracts (§4), including `interaction_type`, `metadata`, `retention_policy_days` |
| `contract_participants` | Invited / active / rejected / suspended senders per contract |
| `app_contracts`, apps, API keys | Which application may use which contract, and its credentials |
| `data_transfers` | One row per async transfer: parties, file, size, checksum marker, sequence, timestamps, status, error, `retry_count`, `next_retry_at`, `retention_status`, `purged_at` |
| `app_arrivals` | One row per received async transfer per authorised application: `arrival_seq`, acknowledgement, and the webhook state (`None`/`Pending`/`Delivered`/`Failed`, attempts, last error) |
| `sync_nonces` | Nonces claimed on the receiver; `expires_at` |
| `sync_audit_log` | One row per sync call on each node, post-anonymisation |
| `audit_logs` | Administrative and protocol events (logins, contract changes, rejections, payload inspection) |
| `users` and roles | Console users |

The profile contracts and the built-in `DPDP-ARTEFACTS` contracts (§15) are ordinary rows in `data_contracts` and `contract_participants`.

`retry_count` and `next_retry_at` are added by `db/05_transfer_retry.sql`, the role by `db/06_node_role.sql` and arrivals by `db/07_inbound_arrivals.sql`. There is no upgrade from 0.3: a 0.3 database that already has a node row fails the role migration by design and must be re-initialised.

## 10. Audit and evidence

| Evidence | Async | Sync |
|---|---|---|
| Per-exchange record | `data_transfers` row on both nodes | `sync_audit_log` row on both nodes |
| Payload | Governed copy on the sender, received copy on the receiver (comparable) | Request and response, post-anonymisation, in the log row |
| Rejections | `audit_logs`: replay, unauthorised sender, contract violation | `sync_audit_log` `ERROR`/`TIMEOUT` rows; replay recorded |
| Payload inspection | `DATA_ACCESS` audit event | n/a (payload is in the log) |

Payloads are stored post-anonymisation; the logs never hold the raw PII a contract masks. Purged payloads leave the metadata row as evidence that the exchange happened.

Export. `export_audit` (admin, Audit screen) returns one document of the node's own records, oldest first: for a `trace_id`, every sync call, transfer, arrival and audit event that carries it. For a `from`/`to` range, everything in the period (at most 20 000 events; the document says if it was cut). Each node exports its own side, so a call across two nodes is two exports joined by the trace id. Payloads are never exported: only ids, parties, status, duration, attempts and the reason for a failure. The document is marked `export_version: "0.4-provisional"` because the specification's trace schema has not been supplied; field names may change to match it. Each export is itself audited (`AUDIT_EXPORTED`).

Test mode. `TSI_DX_NODE_MODE` is `test` or `production`. A node refuses a snapshot of the other environment, in both directions. In a test snapshot every artefact key id must start with `test-`. In a production snapshot none may, so a synthetic key never passes for a real one. The node applies the same rule when it generates keys. Peer calls use https unless the node is in test mode and `TSI_DX_NODE_PEER_SCHEME=http`. In test mode the console shows a banner on every page.

## 11. Operations

| Job | Schedule | Does |
|---|---|---|
| Pending sweep | every 30 s | Starts due `Pending` transfers (new and retrying) |
| Maintenance | `TSI_DX_NODE_MAINTENANCE_SECONDS`, default 3600 | Retention purge; removes sync nonces 24 h past expiry |

| Setting | Purpose |
|---|---|
| `TSI_DX_NODE_MODE` | `test` or `production`; required |
| `TSI_DX_NODE_PROTOCOL`, `_PROTOCOL_VERSION` | The pack (`dpdp` or `demo`) and its wire version |
| `TSI_DX_NODE_REGISTRY_FILE`, `_REGISTRY_TRUST_ROOT`, `_PROFILE_DIR`, `_REGISTRY_POLL_SECONDS` | The trust source ([guide](../guides/registry-and-profile-guide.md)) |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default); `http` only in test mode |
| `TSI_DX_NODE_BOOTSTRAP_TOKEN` | Authorises first-time setup |
| `TSI_DX_NODE_JWT_SECRET` | Session signing key |
| `TSI_DX_NODE_ENV` | `local`/`development`/`dev` relax cookie `Secure` and the JWT requirement |
| `TSI_DX_NODE_MAINTENANCE_SECONDS` | Maintenance interval |
| `TSI_DX_NODE_BRAND_NAME` | Console display name |
| `TSI_EXPORT_PATH` | Active storage path |

Full checklist: [Security Hardening Guide](../guides/security-hardening-guide.md).

## 12. Design decisions

Receiver-authored, multi-participant contracts. The first model was bilateral: a contract named one sender and one receiver partner and had a direction. That did not match practice (a warehouse or API provider defines what it accepts) and forced duplicate contracts per consumer. The model became a single receiver-owned contract with a participants table. Existing bilateral contracts were migrated by promoting the sender to a participant (`db/03_contract_participants.sql`, `db/04_suspended_participant_status.sql`). The UI lost the Direction field and gained an invite flow and an *Invited Nodes* column; initiation for senders is unchanged and lists only contracts where the local node is an Active participant.

Sync lane added without touching async. Real-time calls (eligibility, OTP, decisioning, balance) were riding bespoke APIs outside governance. Rather than bend the batch pipeline, a second delivery engine was added behind the same contract and governance core, selected per contract by `interaction_type` (default `async`, so existing contracts did not change). Reused unchanged: partner registry, identity and PKI utilities, schema validation, audit. New: `SyncEngine`, the nonce and audit tables, client function `execute_sync_request`, per-partner client pooling. Guardrails that still hold. Sync does not change async. Sync is opt-in per contract. Bulk personal data stays on async. Every sync call is audited on both sides. Masking on sync costs some time, by choice. UI additions were an interaction-type choice in the contract wizard, an *Interaction* badge, a *Sync Calls* tab, a *Sync Calls (24h)* dashboard card and a Sync Request audit filter.

Per-message signatures instead of a shared header. The first peer channel trusted a fixed header value. That value is public, so it authenticated nothing. It was first restricted to an allow-list of peer functions, then replaced as the authenticator by signatures made with identity keys the nodes already had. This needs no connector configuration and survives TLS termination in front of the node.

Receiver verifies, never re-transforms. Applying governance on both ends would hash identifiers twice and still leave the receiver trusting the sender's claim. The receiver instead validates against its own contract and checks the anonymised form, which makes it the authority without altering data.

Serialised sends per contract. Sequence numbers must arrive in order for the monotonic check to hold. Allocating and consuming them under one lock per `(contract, receiver)` keeps ordering without a global lock; the cost is that one slow peer delays only its own contract.

v0.4 is a clean break (the DPDP interoperability reference node). The node now does only the profile: one peer signature scheme (`DX-P2P-SIG-V1`, unchanged), one trust source (a signed registry), three fixed roles. The partnership handshake, the unsigned bootstrap calls, the optional-signature setting and the CEF consent channel were removed rather than kept beside the new model. A second trust path or message shape means a second thing to test and to get wrong. Nothing from 0.3 interoperates with 0.4. The node is one implementation of the specification, not its definition: every rule above is meant to be something a native implementation could also show.

One core, protocol packs (0.5). The DPDP rules were moved out of the core into a pack, so that another network can use the same trust, delivery and evidence without them. The demo pack is the second one. Packs are compiled in, not loaded at run time, and a node keeps the protocol it was set up with, so no database holds records from two.

No DPDP headers on the node binding. The service name is in the signed envelope and the sequence number inside the signed JWS, so headers would carry nothing the body hash does not already cover.

Acknowledge by id, never "up to". Arrival sequence numbers can commit out of order, so acknowledging a range could drop an arrival the application never saw.

Compliance rationale. L1 and L2 apply to request and response alike. So real-time calls get field masking enforced on the wire, not hoped for in application code. They also get a Contract Inspector view of the governed fields, and an immutable record of each call. The original design note framed this against India's DPDP Rules (notified November 2025, substantive provisions effective mid-May 2027).

## 13. Limits and known gaps

| Area | Limit |
|---|---|
| Transport | Mutual TLS in production mode only; test mode relies on message signatures. Restrict the P2P port to partners anyway. A node that has just restarted answers `403` to peers until it has loaded the registry, and the sender treats that as final |
| Registry source | A file only; no HTTP fetch. The snapshot sequence and refresh events are kept in memory (events are lost on restart) |
| Artefacts | The artefact library (JCS, JWS with EdDSA or ES256, claim and replay checks) exists and is tested, and its keys are stored in the database, but the `jti` replay cache is in memory and the node does not sign artefacts through any API. Chain verification (DPDP) covers signatures, the event and receipt chains and the PCA window, not full schema validation |
| Data-leg check (DPDP) | Applies to JSON data contracts only. CSV data contracts are not checked: nothing refuses them and nothing looks for `dpdp_ref` or a subject token, so the basis and handle rules are not enforced on CSV. The specification does not say how CSV carries the basis |
| Share artefacts (DPDP) | Not implemented: a fiduciary-to-fiduciary call is always refused |
| Profile (DPDP) | Waiting for the specification author's first profile; the node is tested against a test profile |
| Key storage | Identity private keys are stored in the database as PEM text. Protect the database and its backups. EC P-256 is required for a key the registry will list |
| Scale-out | Sequence ordering, the circuit breaker and the request-id cache are per process; run one node process per database |
| Streaming | No streaming, pub/sub or push; use async and have the receiving system collect |
| Sync payloads | JSON objects only; the node signs each call to the responder (§3.6), and mTLS to it is planned |
| Idempotency | Node-local, 24 hours, successful calls only |
| Retention | Contract-level only; no archive tier. Backups of the storage volume are outside the node |
| Clocks | Required: 5-minute freshness window for both lanes |
| Async size | Whole package in memory as one message |
| JSON bytes | Governance parses and re-writes JSON, so key order and whitespace do not survive a hop. A signed artefact is a string value and passes unchanged; nothing may sign or hash the message's JSON text |
| Webhook | At least once, signed, retried with backoff and marked Failed after 8 attempts; a hint only, the arrival is always held for `collect` |

### Known limits 0.5

- One node process per database. Nothing coordinates two processes on one database.
- No streaming. A message is sent and received whole. An async package is held in memory while it is processed, which bounds its size.
- Keys are plain PEM in the database until C13 (encryption at rest). Protect the database.
- The registry source is a file. There is no refresh over HTTP yet.
- No upgrade path. Use a new database. Migrations run only on a fresh volume, and moving a 0.4 node to 0.5 has not been tested.
- Masking matches field names. A `pii` rule applies to every field of its name, personal or not.
- Sync request and reply contents are kept in both nodes' databases with no retention limit. The retention purge covers async files only.

In the DPDP pack, the extension packs are not built and nodes do not sign artefacts. The [release notes](../release/RELEASE-NOTES.md#3-what-is-not-covered) list the other gaps and what has not been tested.

### Planned work

| Item | Why |
|---|---|
| Encrypt identity private keys at rest | Keys are stored as PEM text; use the KMS abstraction already in the codebase or an external KMS |
| Shared state for scale-out | Required before running more than one node process per database |
| Archive tier for retention | Retention deletes; the console's archive fields are not backed by a job |
| Longer or cross-node idempotency | Only if callers need windows beyond 24 hours |
| OpenAPI description of the Client API | None published |

## 14. Code map

`core/` is the protocol-neutral node, `pack/dpdp/` the DPDP rules, `pack/demo/` the demo protocol, and `app/` assembles them into `target/tsi_dx_node.war`. Tests that need the pack are in `test/`; the core's own are in `core/test/`.


Paths are relative to `core/src/org/tsicoop/dxnode/` unless a module is named.

| Concern | Where |
|---|---|
| Request filter, peer allow-list, signature check | `framework/InterceptingFilter`, `framework/PeerAuth`, `framework/ConsoleAuthFilter` |
| Session, cookies, token | `framework/InputProcessor`, `framework/JWTUtil`, `api/admin/Login` |
| First-time setup | `api/admin/RegisterAdmin` |
| Registry view and refresh | `api/admin/Partners` (read-only), `registry/*`, `runtime/*` |
| Core and packs | `core/` (protocol-neutral), `pack/dpdp/`, `pack/demo/`, `app/` (assembles the WAR and chooses the pack: `Packs`, `InstallPack`); `protocol/ProtocolPack`, `protocol/StoredProtocol`, `db/10_protocol.sql` |
| Role lock | Core: `role/SendGuard`, `role/ReceiveGuard`, `runtime/Gates`, `db/06_node_role.sql`. DPDP: `role/RolePolicy` and the other guards in `pack/dpdp/` |
| Profile, contract ids, reconcile | Core `profile/*` (loader, `ContractIds`, `ProfileReconciler`, `ContractStore`); relationship rules in `pack/dpdp/` |
| Envelope and data leg | `envelope/*` in `pack/dpdp/`, reached through `ProtocolPack` |
| Artefact layer | Core `artefact/*` (JCS, JWS, JWK, key store, claims); `ChainVerifier` in `pack/dpdp/` |
| Inbound delivery | `inbound/Arrivals`, `inbound/ArrivalDispatcher`, `api/client/DX` (`collect`, `acknowledge`) |
| Time | `framework/NodeClock` |
| Node keys | `artefact/ArtefactKeyStore` (sign by key id, optional persistence), `artefact/ArtefactKeyDb`, `PKIUtil.generateSelfSignedEc`, admin functions in `api/admin/Node`; `db/09_node_keys.sql` |
| Trace and deadline | `delivery/Trace`, `delivery/Deadline`, `delivery/DeadlineExceededException`, used by `framework/SyncEngine` and the transfer paths; `db/08_trace.sql` |
| Contracts, participants | `api/admin/DataContract` |
| Async delivery, governance, retry, resend, maintenance | `framework/TransferEngine`, `delivery/RetryPolicy`, `framework/AuditEvents`, `api/admin/DXManager` (inbound) |
| Sync delivery | `framework/SyncEngine` |
| Client API | `api/client/DX` |
| Path confinement | `framework/SafeFilePath` |
| Outbound peer client | `framework/P2PClient` |
| Schemas and migrations | `db/`, `web/WEB-INF/validator/` |

---

## 15. Profile, messages and artefacts

§15.1 to §15.3 are the DPDP pack's use of profiles, messages and artefacts; §15.4 applies to every node.

How a node takes part in the DPDP interoperability profile: which contracts it creates by itself, what a message looks like, and how a signed artefact and an arrival reach the application. The node never judges consent; it checks shape, sender and role, and delivers.

### 15.1 The profile and the reconcile loop

A profile is versioned and machine readable (format: [Profile file format](profile-format.md)), supplied by the specification author, one file per role per version: `<profile_version>/<role>.json`. It defines each service a role hosts: id, caller role and relationship rule, lane, request and response schema, timeout or retry, ordering and idempotency key. The node loads the whole directory or none of it.

- Contract ids are name-based UUIDs, version 5, over `<profile_version>|<service>|<owner node_id>` with a fixed namespace, so any node computes any partner's id without a lookup or an invitation.
- Reconcile runs at start and after every accepted registry snapshot, and is a pure function of the snapshot and the profile. For each profile version the node supports (its registry entry lists it and a pack is loaded): it owns the services of its role's pack. Each registry node whose role may call one under the service's relationship rule is a participant, `Active` while routable and supporting the version, suspended otherwise. For each node that hosts a service this node may call, there is a read-only local copy with this node as a participant. Adding a CM to the registry therefore creates its channels with no change on an existing fiduciary.
- Relationship rules are a closed set named by their text: `any registered CM`, `caller.intermediary_cm_id == owner.cm_id`, `owner.intermediary_cm_id == caller.cm_id`, `caller in owner.declared_processors`, `any registered DP`.
- Terms are frozen. An existing contract is never rewritten, only un-retired. A new profile version creates new contracts; a version the registry no longer lists for this node, or a node that leaves it, retires its contracts. Data contracts are never touched by reconcile.

### 15.2 Messages

Every profile message body, on both lanes and in replies, is an envelope:

```json
{ "dpdp": "1.0", "service": "relay.consent.decision", "message_id": "<uuid>", "correlation_id": "<uuid>",
  "sent_at": "2026-11-27T10:00:00Z", "pack": "lifecycle/1",
  "artefacts": [ "<compact JWS>" ], "body": { } }
```

`pack` is optional: a pack the receiver does not support is answered `ERR_EXTENSION_UNSUPPORTED` (the node supports none yet), a supported pack may add fields, and without one any unknown field is refused. Artefacts travel in `artefacts[]`, never in `body`. The caller's identity comes from the authenticated channel, never the body.

A data contract's message is a data-leg message, not an envelope:

```json
{ "dpdp_ref": { "basis": { "type": "CONSENT", "artefact_id": "pca_..." },
                "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_0123456789ab" },
                "purpose_code": "..." },
  "payload": { } }
```

The subject is the opaque token and never the consent handle (`<alias>@<cm_domain>`). The check is positive: the scheme is `CM_TOKEN` or `FID_ID` and the id matches `^sub_[0-9a-f]{12,64}$`, so a handle fails it without being recognised by shape. Every failure is `ERR_INVALID_REQUEST`; a message with no `dpdp_ref` is `ERR_BASIS_MISSING`. PII rules (L2) apply to the business fields inside `payload`, not to `dpdp_ref`. Both checks run on both lanes, when sending and when receiving, before the contract's own schema.

`DPDP-ARTEFACTS` is a built-in async contract every node owns, whose participants follow the role policy. Its body is empty and closed, so it carries signed artefacts and nothing else, which is what lets a CM use it without carrying data. A signed artefact in it passes through governance unchanged: it is a string value, and the JSON around it is re-written.

### 15.3 The artefact layer

An artefact is a compact JWS. The library signs and verifies with EdDSA (Ed25519) or ES256 only. RS256, `none`, HS256 and every other algorithm are refused, the algorithm must match the key type, and headers naming a key source (`jwk`, `jku`, `x5u`) or `crit` are refused. Payloads are canonicalised with JCS (RFC 8785); the number formatting is tested against the RFC's vectors. Callers sign by key id, so private key material never leaves the key store. The claim check enforces `exp`, `nbf` and `iat` with at most 300 s of skew and accepts a `jti` once. A retired key stops signing but stays published. Limits are in §13.

### 15.4 Inbound delivery to the application

A received async transfer becomes one arrival for each active application authorised on its contract. The application calls `collect` (optional `cursor` and `limit`) and then `acknowledge` with the `arrival_seq` values it has handled. Until acknowledged an arrival is returned again, so a crash between the two loses nothing; the cursor only pages. The same transfer arriving twice (a sender retry) is one arrival, and the record is repeated on the duplicate path so a failure there heals on the retry. An application can also set a webhook: the node posts a short signed notice per arrival (`X-DX-Signature: sha256=<HMAC-SHA256 of the body with the application's secret>`), retries with backoff and marks it Failed after 8 attempts. The webhook is a hint; the arrival is held either way. The console shows waiting arrivals and webhook state on the Transfers screen, and the webhook URL on the API Keys screen. See the [Asynchronous Integration Guide](../guides/asynchronous-integration-guide.md).

### 15.5 What was removed, and why

The 0.3 consent channel (`CEF-EVENTS`, the Consent Exchange Format and the Consent Channel screen) is gone: Its JSON carried a raw `principal_id`. It was a node-only format outside the specification. A bridge to the new format would have meant two shapes for the same thing. A CEF document is now refused on every contract. Consent state, and whether data may be processed, still belong to the receiving application.
