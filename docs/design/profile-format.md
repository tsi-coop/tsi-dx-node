# Profile file format the node loads (proposal)

Status: proposal from the node team, 27 Nov 2026, for the spec author to confirm or change before the first real profile is written. The loader is `org.tsicoop.dxnode.profile.ProfilePack`; any change here is a small change there.

## Layout

`profile/<profile_version>/<role>.json` in the spec repo, one file per role per version. The node reads a directory with that layout (`ProfileSet.load`). One broken file refuses the whole set: a node never runs half a profile.

## One file

```json
{
  "profile_version": "1",
  "role": "CM",
  "services": [
    {
      "id": "relay.consent.decision",
      "caller_roles": ["CM"],
      "relationship": "any registered CM",
      "lane": "sync",
      "request_schema":  { "type": "object", "additionalProperties": false, "properties": { } },
      "response_schema": { "type": "object", "additionalProperties": false, "properties": { } },
      "timeout_ms": 10000,
      "ordering": "NONE",
      "idempotency_key": "request_id"
    },
    {
      "id": "cm.consent.withdraw",
      "caller_roles": ["DF"],
      "relationship": "caller.intermediary_cm_id == owner.cm_id",
      "lane": "async",
      "request_schema": { },
      "retry": { "attempts": 5, "schedule_seconds": [30, 120, 480, 1920] },
      "ordering": "PER_PARTNER",
      "idempotency_key": "request_id"
    }
  ]
}
```

The file's `role` is the **owner** of every service in it. `profile_version` and `role` must match the folder and file name.

## Rules the loader enforces

- Unknown fields are refused, at the top level and in a service.
- `id` is unique within the file. The contract id is `UUIDv5(99f8fe07-6f09-5ea5-8ff1-cb63ce471299, "<profile_version>|<service>|<owner node_id>")`.
- `lane` is `sync` or `async`. A sync service needs `response_schema` and a positive `timeout_ms`. **A reply is an envelope too** (spec 5.2: every profile message body, both lanes), tied to its request by the same `correlation_id`, with artefacts in `artefacts[]`. So `response_schema` describes the whole envelope and constrains its `body`. The node checks the reply in two steps, as for requests: a valid envelope first, then the whole reply against `response_schema`. (A data contract's reply is not enveloped: the data leg is `dpdp_ref` and `payload`.) An async service has neither; it may have `retry` (`attempts` 1 to 50, `schedule_seconds` each 1 to 604800; the node refuses a profile that breaks these limits).
- `caller_roles` has exactly one role, the one the relationship rule requires.
- `request_schema` is JSON Schema. A CM's schemas must be closed (`additionalProperties: false` at every object level), or the node refuses to create the contract.

## Relationship rules (closed set; the text is the identifier)

| Text | Owner | Caller | Meaning |
|---|---|---|---|
| `any registered CM` | CM | CM | any CM in the registry |
| `caller.intermediary_cm_id == owner.cm_id` | CM | DF | a fiduciary calls its own intermediary CM |
| `owner.intermediary_cm_id == caller.cm_id` | DF | CM | a CM calls its own fiduciary's callback service (spec decision D7) |
| `caller in owner.declared_processors` | DF | DP | a processor calls a fiduciary that declares it |
| `owner in caller.declared_processors` | DP | DF | a fiduciary calls one of its declared processors |

The first, third and fourth are in the specification text. The second and fifth are additions the node needs so that a fiduciary can call its CM and its processor; please confirm them or give the intended wording.

## Answered by the author (27 Nov 2026)

- Replies are enveloped on profile contracts, so `response_schema` describes the whole envelope (see the rule on sync services above). A data contract's reply is not enveloped.

- `ordering` is `NONE` for now, and it is the only value allowed (30 Nov 2026). The specification does not need the transport to order messages: consent events and receipts carry their own hash-chained sequence (`seq`, `receipt_seq`), so a receiver verifies order from the records. `PER_PARTNER` returns when the node can enforce it.

- `idempotency_key` is one of three values (30 Nov 2026): `request_id` (the body carries a request id), `erasure_request_id`, or `artefact_digest` (the service carries a signed record, such as a receipt or acknowledgement, and a later one must not be taken for a duplicate). A second delivery with the same value for the same service is a duplicate, whatever its `message_id`. The loader refuses any other value. The node stores the value and does not yet drop duplicates itself; the application does.

## Still to confirm

1. Is one owner role per file, with one caller role per service, the intended shape? A service several roles may call would need `caller_roles` to hold more than one and the rule to be per caller role.
2. ~~A sync service's `sync_responder_url` is local, so the node keeps it out of the profile.~~ **Settled and built:** the URL stays out of the profile. The host node sets it with `set_profile_responder` (Data Contracts API) after the contract exists. That is the only change allowed on a profile contract, and only on the hosting node. See the Registry and Profile Guide.
