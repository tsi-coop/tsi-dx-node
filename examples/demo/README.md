# Partner demo

Two nodes on this machine exchange synthetic data directly. Each use case is a folder here; one command runs them all.

```bash
examples/demo/demo.py run       # from a fresh checkout; exits non-zero on any failure
```

You need Docker with Compose, a JDK and Maven, `openssl` and Python 3 (standard library only). The first run builds the
image `tsi-dx-node:demo` from your checkout.

| Command | Does |
|---|---|
| `demo.py run [use case ...]` | Starts the nodes if needed and runs the use cases (default: all) |
| `demo.py up` | Starts the nodes with contracts ready, to look around in the consoles |
| `demo.py down` | Stops them and keeps their data |
| `demo.py reset` | Stops them and deletes their data and generated secrets |

`--no-build` reuses the built image. `DX_IMAGE` runs another image. `DX_DEMO_PORT_A` and `DX_DEMO_PORT_B` change the
console ports (default 28082 and 28083, this machine only). The stack is the Compose project `dxdemo` and shares no
name, network, volume or port with other stacks. Passwords are generated into `.state/state.json`; never commit it.

| Use case | Between |
|---|---|
| [`loan-files`](loan-files/README.md) | Bank and lending partner |

## What the demo is, and is not

v0.4 speaks only DPDP, so node A takes the data fiduciary role and node B the data processor role, and the runner wraps
each record in a `dpdp_ref` block with made-up values. Use synthetic data only. The registry is signed by a throw-away
development key. There is no tunnel here: a run between two machines is a separate check.

## Adding a use case

Create `examples/demo/<name>/` with a `usecase.json`, the schemas and data it names, a `responses.json` if it has a
sync contract, and a README. `run` finds it by itself; no Java, database or other folder changes.

`usecase.json` holds `title`, `description`, `purpose_code`, `parties` (name to node `a` or `b`; node A may call node B
and be called by it), `contracts` and `steps`. Schemas describe the business record only.

| Contract field | Meaning |
|---|---|
| `id`, `name`, `sender`, `receiver` | The receiver authors the contract |
| `lane` | `async` or `sync`; `sync` also needs `response_schema` |
| `schema` | JSON Schema file for the record |
| `pii` | Field to `MASK`, `HASH` or `TOKENIZE`. **Top-level fields only**: the node does not reach into lists or objects |

| Step `action` | Fields | Passes when |
|---|---|---|
| `send` | `contract`, `data`, optional `refused` | The record arrives, with `pii` fields anonymised |
| `ask` | `contract`, `data`, `reply` or `refused` | The answer contains the fields in `reply` |
| `reconcile` | `received_in`, `list`, `mine`, `key`, `compare`, `mismatches` | Exactly those mismatches are found |
| `suspend`, `reinstate` | `party` (for `suspend`) | Both nodes load the new registry |

Every step needs `id` and `label`; `send` and `ask` also name the acting party in `by`. `refused` is text the refusal
must contain. A use case MUST show a bad record being refused.

A use case that needs a new role, call rule or message check is a new protocol, not a use case.
