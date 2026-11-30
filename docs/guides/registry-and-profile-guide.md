# Registry and Profile Guide

How a v0.4 node decides whom to trust and which channels to open. For the design see [Architecture](../design/architecture.md) sections 3 and 15; for the profile file format see [Profile file format](../design/profile-format.md).

A node has **one role** (CM, DF or DP), fixed at setup, and trusts **only the nodes in a signed registry**. There is no partner handshake and no way to add a partner by hand. From the registry and a **profile** the node works out, by itself, which contracts to create and who may use them.

## Settings

All are environment variables. With the first three not all set, the node has no way to trust anyone and refuses every peer call.

| Variable | Meaning |
|---|---|
| `TSI_DX_NODE_MODE` | `test` or `production`. Required, no default. A snapshot for the other environment is refused |
| `TSI_DX_NODE_REGISTRY_FILE` | Path of the signed registry snapshot (a compact JWS). The only source in this release |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | Path of a JWKS file with the registry signer's public key(s). Pinned out of band: only this signer is accepted |
| `TSI_DX_NODE_PROFILE_DIR` | Directory laid out as `<profile_version>/<role>.json` |
| `TSI_DX_NODE_REGISTRY_POLL_SECONDS` | How often to check whether a refresh is due. Default 60. A refresh is due at half the snapshot's validity |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default) or `http`. `http` is accepted only in test mode, for a local test network |

The files may be put in place after the server starts: the node waits and retries. The node's own id and role come from setup, not from these settings.

## What the node does with the registry

1. **Verifies** each snapshot as a whole (signature, validity of at most 24 hours, strictly increasing sequence number, environment, unique ids, role-specific fields, references that resolve). A snapshot that fails is refused and the previous good one stays in use until its own `valid_until`.
2. **Fails closed.** Past `valid_until` with no good replacement, every peer call is refused.
3. **Rewrites the partner table** from it: every other node is `Active` while the registry lists it `ACTIVE` or `RETIRING`, and `Inactive` otherwise or when it disappears, with the transport key the registry publishes.
4. **Reconciles contracts** against the profile (below).
5. **Checks the registry's role** for itself against the role it was set up with. If they differ, or the node is not listed, nothing is reconciled and calls stay refused.

A suspension or revocation takes effect for the next call after the next refresh. The Registry screen shows the snapshot held, how long it is valid, the reason the last refresh was refused, and the partner list; **Refresh now** (or `refresh_registry`) fetches immediately.

## The profile

A profile is supplied by the specification author, versioned, one file per role per version. It defines the services a role hosts and who may call each. A node creates, from the profile pack for its role:

- its **own service contracts**, with every registry node that the service's relationship rule allows as a participant (active while routable and supporting the version, suspended otherwise); and
- a **read-only local copy** of each partner service it may call.

Contract ids are computed, so two nodes agree without a lookup. Terms are frozen: a new profile version makes new contracts, and a version the registry stops listing for the node retires its contracts. The node also owns a built-in `DPDP-ARTEFACTS` contract for exchanging signed artefacts. These contracts appear in the Data Contracts screen labelled **Profile**, cannot be edited, invited to or suspended, and can be `Retired`.

### A sync service needs a responder

A profile cannot name the internal service that answers a sync service, because that address belongs to the node's operator. A node therefore creates each sync service without one, and it cannot answer calls until the operator sets it. On the node that hosts the service:

```json
{ "_func": "set_profile_responder", "contract_id": "<service contract id>", "sync_responder_url": "http://app:8080/relay" }
```

The first call also makes the responder secret and returns it once (`sync_responder_secret`); the node signs every forwarded call with it (see the Synchronous Integration Guide, section 2). A later call changes the URL and keeps the secret. `rotate_responder_secret` replaces the secret and works on profile contracts too. Nothing else on a profile contract can change: its schemas, timeout and relationship stay frozen. Only the hosting node may do this, and a call to a partner's copy, an async service or a data contract is refused.

## Roles in one table

| Caller | May call | Never |
|---|---|---|
| CM | Other CMs; a fiduciary whose intermediary it is | A processor; another CM's fiduciary |
| DF | Its intermediary CM; its declared processors | Another CM; an undeclared processor; another fiduciary without a live share artefact |
| DP | The fiduciaries that declare it | Any CM |

A refusal is `ERR_ROLE_NOT_PERMITTED`, enforced at the caller and again at the receiver. A CM can never create, host or accept a data contract, and its contract schemas must be closed so it cannot carry personal data.

## Local testing

`examples/scripts/` starts a two-node stack (`stack.sh`) and its step 02 writes a registry, trust root and profile with a development helper (`DevRegistryTool`, in the test sources). That registry is valid for 24 hours, lists Node A as a DF with Node B as its processor, and **is not the registry used in conformance**. See the [Local P2P Testing Guide](local-testing-guide.md).

## Not yet built

Refreshing the registry over HTTP, share artefacts (a fiduciary-to-fiduciary call is always refused), and the profile itself (the node is tested against a test profile until the author's first one arrives).
