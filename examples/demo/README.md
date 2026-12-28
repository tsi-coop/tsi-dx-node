# Partner demo

Two nodes on this machine exchange synthetic data directly. Each use case is a folder here; one command runs them all.

```bash
examples/demo/demo.py run       # from a fresh checkout; exits non-zero on any failure
```

To see it step by step as each of the two parties, start the screens and open the address it prints:

```bash
examples/demo/demo.py screens
```

You need Docker with Compose, a JDK and Maven, `openssl` and Python 3 (standard library only). The first run builds the
image `tsi-dx-node:demo` from your checkout.

| Command | Does |
|---|---|
| `demo.py run [use case ...]` | Starts the nodes if needed and runs the use cases (default: all) |
| `demo.py screens` | Starts the nodes with contracts ready and serves the screens until Ctrl+C |
| `demo.py up` | Starts the nodes with contracts ready, to look around in the consoles |
| `demo.py down` | Stops them and keeps their data |
| `demo.py reset` | Stops them and deletes their data and generated secrets |

`--no-build` reuses the built image. `DX_IMAGE` runs another image. `DX_DEMO_PORT_A` and `DX_DEMO_PORT_B` change the
console ports (default 28082 and 28083, this machine only), and
`DX_DEMO_PORT_SCREENS` the screens' port (28090). The stack is the Compose project `dxdemo` and shares no
name, network, volume or port with other stacks. Passwords are generated into `.state/state.json`; never commit it.

| Use case | Between |
|---|---|
| [`loan-files`](loan-files/README.md) | Bank and lending partner |
| [`background-verification`](background-verification/README.md) | Employer and verifier |
| [`cyber-assurance`](cyber-assurance/README.md) (preview) | Bank and vendor |

## The screens

The screens use the same folders and code as the command line. Steps run in order; "Start this use case again" goes back
to the first. They hold the nodes' credentials, so they listen on this machine only and need the key in the printed
address. Never put them behind a tunnel or proxy. Don't use `run` while someone is using the screens: both change the
same nodes.

The consoles are linked as `localhost` (node A) and `127.0.0.1` (node B) so that you can be signed in to both. The
console cannot be linked to a single record, so each step quotes the ID to look for.

Walk through the screens before each partner session: `run` does not exercise the page.

## What the demo is, and is not

v0.4 speaks only DPDP, so node A takes the data fiduciary role and node B the data processor role, and the runner wraps
each record in a `dpdp_ref` block with made-up values. Use synthetic data only. The registry is signed by a throw-away
development key.

## Between two machines

[`tunnel/README.md`](tunnel/README.md) has the kit for partners who each run a node on their own machine.

## Adding a use case

Create `examples/demo/<name>/` with a `usecase.json`, the schemas and data it names, a `responses.json` if it has a
sync contract, and a README. `run` finds it by itself; no Java, database or other folder changes.

`usecase.json` holds `order` (place in the list), `title`, `description`, `purpose_code`, the screens' `party_names` and `labels` (field to words), `parties` (name to node `a` or `b`; node A may call node B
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
| `overdue` | `received_in` (steps, oldest first), `at`, `due`, `as_of`, `outcomes` | Each record's successor is judged as expected against its `due` time |
| `suspend`, `reinstate` | `party` (for `suspend`) | Both nodes load the new registry |

A step's optional `note` is shown under it on the screens. Every step needs `id` and `label`; `send` and `ask` also name the acting party in `by`. `refused` is text the refusal
must contain. A use case MUST show a bad record being refused.

A use case that needs a new role, call rule or message check is a new protocol, not a use case.
