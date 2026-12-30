# Registry and Profile Guide

**For:** whoever sets up a node and decides what it trusts.

**You will learn:** what the registry and profile are, which settings point the node at them, and how to check that it works.

## The idea

Two files tell a node what to do.

- The **registry** is a signed list of who is taking part. A node talks only to the nodes in it. There is no handshake, and you cannot add a partner by hand.
- The **profile** lists the services each role offers, and who may call them. From the two files the node creates its service contracts by itself.

Why a signed list? Every node can check it for itself. Nobody has to trust the server that delivered it, only the key that signed it.

This guide describes the **DPDP** pack. A demo node uses the same settings, with the differences under [Demo nodes](#demo-nodes).

A DPDP node has **one role**, chosen at setup: consent manager (**CM**), data fiduciary (**DF**) or data processor (**DP**).

## Quick start: see a registry at work

**Step 1: start two nodes and give them a registry.** Follow [Example scripts](../../examples/scripts/README.md#start-node-a-and-node-b), then:

```bash
cd examples/scripts
./01-node-setup.sh && ./02-identity-and-registry.sh
```

Step 02 makes a key for each node, writes a test registry, trust root and profile to `.state/registry`, and waits until each node sees the other.

**Step 2: look at it.** Open <http://localhost:8082>, sign in as `admin@example.org` with `Passw0rd!x`, and open **Registry**.

*Checkpoint:* the snapshot is valid, and `NODE-B-NORTH` is listed as `Active`. The page is read-only.

This test registry is for your machine only. It is not the registry used in conformance.

## Settings

All are environment variables. The node needs the registry file, the trust root and the profile directory. Without all three, it refuses every call from another node.

| Variable | Meaning |
|---|---|
| `TSI_DX_NODE_MODE` | Required. `test` or `production`. A registry for the other one is refused |
| `TSI_DX_NODE_PROTOCOL` | `dpdp` (default) or `demo`. Stored at first setup. It cannot be changed |
| `TSI_DX_NODE_PROTOCOL_VERSION` | Optional. `1.0` only in this release |
| `TSI_DX_NODE_REGISTRY_FILE` | The signed registry snapshot (a compact JWS). A file is the only source in this release |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | A JWKS file with the signer's public key. Only this key is accepted, so get it by a route you trust |
| `TSI_DX_NODE_PROFILE_DIR` | Profile directory, laid out as `<profile_version>/<role>.json` |
| `TSI_DX_NODE_REGISTRY_POLL_SECONDS` | How often to check whether a refresh is due. Default 60 |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default). `http` is allowed only in test mode |

You may put the files in place after the node starts. It waits and tries again. The node's id and role come from setup, not from these settings.

## What the node does with the registry

1. **Checks the whole snapshot.** Signature, validity of at most 24 hours, a sequence number higher than the last, the right environment, unique ids, role fields and references. If anything is wrong, it keeps the last good one until that expires.
2. **Fails closed.** Once the snapshot expires with no good replacement, every call from and to another node is refused.
3. **Updates the partner list.** A node listed as `ACTIVE` or `RETIRING` is `Active`. Any other, or one that is gone, is `Inactive`.
4. **Updates contracts** from the profile.
5. **Checks its own role.** If the registry gives a different role, or does not list this node, nothing is updated and calls stay refused.

A node is refreshed at half the snapshot's validity. So a suspension takes effect for the next call after the next refresh. The **Registry** screen shows the snapshot, how long it is valid, why the last refresh was refused, and the partners. **Refresh now** (or `refresh_registry`) fetches at once.

## The profile

The specification's author writes the profile: one file for each role, for each version. The format is in [Profile file format](../design/profile-format.md).

From its own role's file, a node creates:

- its **own service contracts**, with every node that may call each service as a participant;
- a **read-only copy** of each partner service it may call.

Both nodes work out the same contract ids, so they need not agree on them first. The terms are fixed. A new profile version makes new contracts, and a version the registry drops for the node retires its contracts. The node also has a built-in `DPDP-ARTEFACTS` contract for sending signed artefacts.

In the console these contracts are labelled **Profile**. You cannot edit, invite to or suspend them.

### Give each sync service a responder

A sync service is answered by your own internal service. The profile cannot know its address. So the node creates the service without one, and it cannot answer until you set it. On the node that hosts the service:

```json
{ "_func": "set_profile_responder", "contract_id": "<service contract id>", "sync_responder_url": "http://app:8080/relay" }
```

The first call also returns the responder secret, once (`sync_responder_secret`). Your node signs every call to the responder with it. See the [Synchronous Integration Guide](synchronous-integration-guide.md#2-build-the-responder), section 2.

A later call changes the URL and keeps the secret. `rotate_responder_secret` replaces the secret. Nothing else on a profile contract can change. Only the hosting node can do this.

## Who may call whom

| Caller | May call | Never |
|---|---|---|
| CM | Other CMs. A fiduciary whose intermediary it is | A processor. Another CM's fiduciary |
| DF | Its intermediary CM. Any registered processor | Another CM. Another fiduciary without a live share artefact |
| DP | The fiduciaries that declare it | Any CM |

A refused call gets `ERR_ROLE_NOT_PERMITTED`. Both the caller and the receiver check.

A consent manager carries consent, never data. It cannot create, host or accept a data contract, and its contract schemas must be closed.

## Demo nodes

| | DPDP | Demo |
|---|---|---|
| Registry `typ` | `dpdp-registry+jwt` | `demo-registry+jwt` |
| Node fields | The common ones, plus role fields, and `entries` for consent managers | Common only: `node_id`, `fqdn`, `status`, `transport_public_key`, `artefact_jwks`, `profile_versions`, `jwks_uri` |
| Who may call whom | The table above | Any listed, active partner |
| Profile | One file per role per version | None. `TSI_DX_NODE_PROFILE_DIR` must still name a directory, holding an empty one |
| Service contracts | Created from the profile | None. Partners agree data contracts by invitation |
| Unknown or suspended peer | `ERR_CM_NOT_REGISTERED` | `ERR_UNKNOWN_PEER`, `ERR_PEER_SUSPENDED` |

`examples/demo/registry.py` makes and publishes a demo registry. See [the demo between machines](../../examples/demo/tunnel/README.md#registry-operator). It signs with a key made for demonstrations.

## Not yet built

- Fetching the registry over HTTP. The demo kit fetches it to a file.
- Share artefacts. A call from one fiduciary to another is always refused.
- The DPDP profile itself. The node is tested against a test profile until the author's first one arrives.

For the design, see [Architecture](../design/architecture.md), sections 3 and 15.
