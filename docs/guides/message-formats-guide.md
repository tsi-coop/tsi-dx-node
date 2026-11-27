# Message Formats Guide

The two message shapes a v0.4 node accepts, how they are checked, and which error you get. The design is in [Architecture §15](../design/architecture.md#15-profile-messages-and-artefacts).

The node checks **shape and sender**. It never decides whether a consent is valid or whether data may be processed; that stays with the receiving application.

## 1. Data-leg message (data contracts)

What a fiduciary sends a processor over a data contract (JSON contracts):

```json
{
  "dpdp_ref": {
    "basis": { "type": "CONSENT", "artefact_id": "pca_demo_0001" },
    "subject_ref": { "scheme": "CM_TOKEN", "id": "sub_0123456789ab" },
    "purpose_code": "LOAN_PROCESSING"
  },
  "payload": { "applicant_id": "A-1001", "amount": 250000 }
}
```

| Field | Rule |
|---|---|
| `dpdp_ref.basis` | `type` `CONSENT` and a non-empty `artefact_id` |
| `dpdp_ref.subject_ref.scheme` | `CM_TOKEN` or `FID_ID` (case-sensitive) |
| `dpdp_ref.subject_ref.id` | The opaque subject token: `^sub_[0-9a-f]{12,64}$`. **Never the person's handle** (`<alias>@<cm_domain>`) |
| `dpdp_ref.purpose_code` | Non-empty |
| `payload` | An object: your business fields. The contract's schema and PII rules apply to it |
| Anything else at the top level | Refused |

The check is positive (the id must match the token pattern), so a handle fails it without the node recognising handles by shape. The same check runs when sending and when receiving, on both lanes, before the contract's own schema.

**Known limitation.** CSV data contracts are **not checked**: the node neither refuses them nor looks for `dpdp_ref`, so the basis and subject rules are not enforced on CSV. The specification does not yet say how CSV carries the basis.

## 2. Envelope (profile contracts and `DPDP-ARTEFACTS`)

Every message on a profile contract, in both lanes and in **replies**:

```json
{
  "dpdp": "1.0",
  "service": "relay.consent.decision",
  "message_id": "6f1c2a1e-7b1b-4b53-9d58-2f1d4f6a9a10",
  "correlation_id": "0a7d3d2e-2c0b-4f4a-8a53-0f7f4b5d9e11",
  "sent_at": "2026-11-27T10:00:00Z",
  "pack": "lifecycle/1",
  "artefacts": [ "eyJhbGciOi...compact.JWS" ],
  "body": { }
}
```

| Field | Rule |
|---|---|
| `dpdp` | A `1.x` version |
| `service` | The service id. It is in the signed body, so changing it after signing breaks the signature |
| `message_id`, `correlation_id` | UUIDs. A reply carries the request's `correlation_id`, and a reply with a different one is refused |
| `sent_at` | ISO-8601 instant |
| `artefacts` | Compact JWS strings only. Artefacts never go inside `body` |
| `body` | An object, checked against the service's schema |
| `pack` | Optional, `name/version`. A pack the node does not support is `ERR_EXTENSION_UNSUPPORTED`; a supported pack may add fields. Without a pack any unknown field is refused. The node supports no pack yet |

`DPDP-ARTEFACTS`, the contract every node owns for exchanging signed artefacts, takes this envelope with an **empty, closed `body`**, so a consent manager can use it without carrying data. A signed artefact in `artefacts[]` is a string and passes unchanged through both nodes; the JSON around it is re-written, so never sign or hash the message's JSON text.

## 3. Errors

| Code | When |
|---|---|
| `ERR_INVALID_REQUEST` | A message that breaks its shape: a handle or malformed token, an unknown scheme, an unknown field, a bad envelope field |
| `ERR_BASIS_MISSING` | A data-leg message with no `dpdp_ref`, or no consent basis in it |
| `ERR_EXTENSION_UNSUPPORTED` | An envelope names a pack this node does not support |
| `ERR_INVALID_RESPONSE` | A reply outside the contract's response schema, or not a valid envelope on a profile contract. Node-local; maps to `ERR_INVALID_REQUEST`. The client API returns `502` |
| `ERR_ROLE_NOT_PERMITTED` | The role policy does not allow the call, or a CM data contract, or a CM schema that is not closed |
| `ERR_PII_IN_PAYLOAD` | At a CM, a field the contract's schema does not name |
| `ERR_CM_NOT_REGISTERED` | The peer is absent, suspended or revoked in the registry, or the registry snapshot is missing or expired (fails closed) |
| `ERR_SHARE_NOT_CONSENTED` | A fiduciary calling another fiduciary without a live share artefact |

A CEF v1 document from 0.3 is refused on every contract.

### Mapping to the standard set

The standard set is closed: `ERR_CM_NOT_REGISTERED`, `ERR_INVALID_JWS_SIGNATURE`, `ERR_NOTICE_HASH_MISMATCH`, `ERR_ARTEFACT_EXPIRED`, `ERR_REPLAY_DETECTED`, `ERR_INVALID_HANDLE_FORMAT`, `ERR_EVENT_CHAIN_BROKEN`, `ERR_PROCESSOR_UNREACHABLE`, `ERR_PII_IN_PAYLOAD`, `ERR_BASIS_MISSING`, `ERR_EXTENSION_UNSUPPORTED`, `ERR_INVALID_REQUEST`. The node reports finer codes locally and sends the standard code on the wire (`protocol.ErrorCodes`):

| Node code | Standard code |
|---|---|
| `ERR_UNKNOWN_CM`, `ERR_CM_SUSPENDED` | `ERR_CM_NOT_REGISTERED` |
| `ERR_REGISTRY_EXPIRED`, `ERR_REGISTRY_UNAVAILABLE` (fail closed, no valid snapshot) | `ERR_CM_NOT_REGISTERED` |
| `ERR_PROCESSOR_UNCONFIRMED` | `ERR_PROCESSOR_UNREACHABLE` |
| `ERR_SHARE_NOT_CONSENTED`, `ERR_WITHDRAWAL_NOT_AUTHORISED`, `ERR_INVALID_RESPONSE` | `ERR_INVALID_REQUEST` |
| `ERR_ROLE_NOT_PERMITTED` | none: node-only, reported as itself |

`ERR_INVALID_HANDLE_FORMAT` is for handle resolution only and is never used for a handle on the data leg (that is `ERR_INVALID_REQUEST`). The REST status for each code is not part of this table; the node today returns `400` for shape errors, `403` for role and registry refusals, and `502` for a bad reply.
