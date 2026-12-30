# Message Formats Guide

**For:** developers who build the messages a DPDP node carries.

**You will learn:** the two message shapes, what the node checks, and what each error means.

## The idea

The node checks the **shape** of a message and **who sent it**. It does not decide whether a consent is valid, or whether the data may be used. Your application decides that.

There are two shapes:

| You are sending | Shape |
|---|---|
| Your own data, over a data contract | [Data-leg message](#1-data-leg-message-data-contracts) |
| A consent or erasure service call, or a signed artefact | [Envelope](#2-envelope-profile-contracts-and-dpdp-artefacts) |

A [demo](../../examples/demo/README.md) node uses neither. A message is your record itself, checked against the contract's schema. Its error codes are `ERR_UNKNOWN_PEER`, `ERR_PEER_SUSPENDED`, `ERR_REGISTRY_EXPIRED`, `ERR_REGISTRY_UNAVAILABLE`, `ERR_INVALID_SIGNATURE`, `ERR_EXPIRED`, `ERR_REPLAY_DETECTED`, `ERR_INVALID_REQUEST`, `ERR_INVALID_RESPONSE` and `ERR_NOT_PERMITTED`. The rest of this guide is about DPDP.

## 1. Data-leg message (data contracts)

This is what a fiduciary sends a processor, on a JSON data contract.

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

`dpdp_ref` says why you may send the data. `payload` is the data.

| Field | Rule |
|---|---|
| `dpdp_ref.basis` | `type` is `CONSENT`, with a non-empty `artefact_id` |
| `dpdp_ref.subject_ref.scheme` | `CM_TOKEN` or `FID_ID`. Capitals matter |
| `dpdp_ref.subject_ref.id` | An opaque token: `^sub_[0-9a-f]{12,64}$` |
| `dpdp_ref.purpose_code` | Not empty |
| `payload` | An object with your business fields. The contract's schema and masking rules apply to it |
| Anything else at the top level | Refused |

**Never send the person's handle** (`<alias>@<cm_domain>`). The id must match the token pattern, so a handle fails. The node does not need to recognise handles to refuse them.

The same check runs when sending and when receiving, on both lanes, before the contract's own schema.

**Known limitation.** CSV data contracts are **not checked**. The node does not look for `dpdp_ref` in a CSV file. The specification does not yet say how CSV carries the basis.

## 2. Envelope (profile contracts and `DPDP-ARTEFACTS`)

Every message on a profile contract uses an envelope. That includes **replies**, on both lanes.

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
| `service` | The service id. It is inside the signed body, so it cannot be changed after signing |
| `message_id`, `correlation_id` | UUIDs. A reply carries the request's `correlation_id`. A different one is refused |
| `sent_at` | ISO-8601 time |
| `artefacts` | Compact JWS strings only. Artefacts never go inside `body` |
| `body` | An object, checked against the service's schema |
| `pack` | Optional, `name/version`. The node supports no extension pack yet, so it answers `ERR_EXTENSION_UNSUPPORTED`. Without `pack`, any unknown field is refused |

### Sending signed artefacts

Every node has a contract called `DPDP-ARTEFACTS`. It takes this envelope with an **empty, closed `body`**. So a consent manager can use it without carrying data.

A signed artefact is a string in `artefacts[]`. It passes through both nodes unchanged. The JSON around it is written again, so never sign or hash the message's JSON text.

## 3. Errors

| Code | What it means |
|---|---|
| `ERR_INVALID_REQUEST` | The shape is wrong: a handle or bad token, unknown scheme, unknown field or bad envelope field |
| `ERR_BASIS_MISSING` | No `dpdp_ref`, or no consent basis in it |
| `ERR_EXTENSION_UNSUPPORTED` | The envelope names a pack this node does not support |
| `ERR_INVALID_RESPONSE` | The reply does not match the contract's response schema, or is not a valid envelope. Your application gets `502` |
| `ERR_ROLE_NOT_PERMITTED` | The role rules do not allow the call. Also a CM data contract, or a CM schema that is not closed |
| `ERR_PII_IN_PAYLOAD` | At a CM, a field the contract's schema does not name |
| `ERR_CM_NOT_REGISTERED` | The peer is missing, suspended or revoked in the registry, or there is no valid registry |
| `ERR_SHARE_NOT_CONSENTED` | A fiduciary called another fiduciary without a live share artefact |

A CEF v1 document from 0.3 is refused on every contract.

### What goes on the wire

The specification has a fixed set of codes. The node may report a finer code to you, and send the standard one to the partner.

| Node code | Sent as |
|---|---|
| `ERR_UNKNOWN_CM`, `ERR_CM_SUSPENDED` | `ERR_CM_NOT_REGISTERED` |
| `ERR_REGISTRY_EXPIRED`, `ERR_REGISTRY_UNAVAILABLE` | `ERR_CM_NOT_REGISTERED` |
| `ERR_PROCESSOR_UNCONFIRMED` | `ERR_PROCESSOR_UNREACHABLE` |
| `ERR_SHARE_NOT_CONSENTED` (SHR-002), `ERR_WITHDRAWAL_NOT_AUTHORISED`, `ERR_INVALID_RESPONSE` | `ERR_INVALID_REQUEST` |

The standard set is: `ERR_ROLE_NOT_PERMITTED` (ROL-011), `ERR_CM_NOT_REGISTERED`, `ERR_INVALID_JWS_SIGNATURE`, `ERR_NOTICE_HASH_MISMATCH`, `ERR_ARTEFACT_EXPIRED`, `ERR_REPLAY_DETECTED`, `ERR_INVALID_HANDLE_FORMAT`, `ERR_EVENT_CHAIN_BROKEN`, `ERR_PROCESSOR_UNREACHABLE`, `ERR_PII_IN_PAYLOAD`, `ERR_BASIS_MISSING`, `ERR_EXTENSION_UNSUPPORTED` and `ERR_INVALID_REQUEST`. The list is in `protocol.ErrorCodes`.

`ERR_INVALID_HANDLE_FORMAT` is only for handle lookup. A handle in a data-leg message is `ERR_INVALID_REQUEST`.

Today the node returns `400` for shape errors, `403` for role and registry refusals, and `502` for a bad reply.

The design is in [Architecture §15](../design/architecture.md#15-profile-messages-and-artefacts).
