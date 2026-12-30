# Partner demo

Organisations exchange data directly, node to node, under agreed contracts. There is no central server holding the data:
a signed registry only says who is taking part. All data here is **synthetic**.

| Demo | Who takes part | What is exchanged |
|---|---|---|
| Loan approvals | A bank and its fintechs (on two machines); a bank and a lending partner (on one) | Loan applications and decisions; loan files and repayments |
| Background verification | An employer and verifiers | Verification requests, results, "is it still current?" |
| Cyber assurance (preview, not tprm compatible) | A vendor and its client banks | Control heartbeats, incidents, "where does this control stand?" |

There are two ways to run them:

- [**Between machines**](#between-machines): each organisation runs its own node, reached over a Cloudflare quick tunnel.
  Data is sent by hand. Use this with partners.
- [**On one machine**](#on-one-machine): two nodes side by side, with scripted steps or browser screens. Use this to try
  it out or to check a build.

## What you need

Docker with Compose, a JDK and Maven, `openssl`, `python3` (standard library only) and this repository. Every command
below runs from `examples/demo/`.

```bash
git clone <repository> && cd tsi-dx-node/examples/demo     # both machines on the same branch
```

The first start builds the image `tsi-dx-node:demo` from your checkout, which takes a few minutes. All demos share it.
`--no-build` reuses it; `DX_IMAGE` runs another image.

## Between machines

The first machine runs its node and serves the registry. It invites each other organisation with a link; that machine
joins with one command. **The first machine needs Linux.**

| Demo | Command | First machine | Other machines | Guide |
|---|---|---|---|---|
| Loan approvals | `./loan.py` | `BANK-NODE` | `FINTECH-A`, `FINTECH-B`, ... | [loan](feeds/loan-approval/README.md) |
| Background verification | `./bgv.py` | `EMPLOYER-NODE` | `VERIFIER-A`, ... | [bgv](feeds/background-verification/README.md) |
| Cyber assurance | `./cyber.py` | `VENDOR-NODE` | `BANK-A`, `BANK-B`, ... | [cyber](feeds/cyber-assurance/README.md) |

Read [what partners need to know](tunnel/README.md#tell-partners-first) before inviting one: Cloudflare can read the
traffic.

### Set up

The same three steps for every demo. Replace `loan.py` and `FINTECH-A` with the demo and node you want.

```bash
# 1. First machine: leave running
./loan.py host

# 2. First machine, second terminal: prints a join command
./loan.py invite FINTECH-A

# 3. Other machine: run the printed command, leave running
./loan.py join https://….trycloudflare.com/join/…
```

Wait for `Ready to exchange` on both machines. A new tunnel address can take a few minutes to start working.

- **The link is the trust.** The first machine to use it owns that ID, so send it privately. Compare the key
  fingerprints that both sides print.
- Run `invite` once for each further organisation, with a new ID. Each exchanges with the first machine only and sees
  only its own records.
- `./loan.py members` shows who is in the network.

### Run

Use a second terminal on each machine. IDs such as `BGV-4821` are printed by `send` and listed by `inbox`.

**Loan approvals**

```bash
./loan.py send --amount 250000 --name "Asha"    # fintech
./loan.py inbox                                  # bank: PAN and phone arrive masked
./loan.py approve FINTECH-A-XXXXXX               # bank (--amount), or: reject ID --reason "income too low"
./loan.py inbox                                  # fintech: the decision
```

**Background verification**

```bash
./bgv.py send --name "Asha"      # employer
./bgv.py inbox                   # verifier: the ID number arrives masked
./bgv.py verify BGV-4821         # verifier, or: discrepancy ID, unable ID (--reason)
./bgv.py inbox                   # employer: the result
./bgv.py ask BGV-4821            # employer: still current? answered while you wait
./bgv.py withdraw BGV-4821       # verifier
./bgv.py ask BGV-4821            # employer: now "NOT current"
```

**Cyber assurance**

```bash
./cyber.py heartbeat --due 2                 # vendor: all controls, to every bank; the next within 2 minutes
./cyber.py inbox                             # bank: "on time"
./cyber.py incident --severity critical      # vendor: --to BANK-A tells that bank only
./cyber.py control encryption.at_rest fail   # vendor: its own record; nothing is sent
./cyber.py ask encryption.at_rest            # bank: FAIL, answered by the vendor's node
./cyber.py inbox                             # bank, 2 minutes later: "OVERDUE", and the incident
```

### Pause, resume and tear down

| To | Do | Kept |
|---|---|---|
| Pause | Ctrl+C in the `host` or `join` terminal. Resume with the same command | Containers, addresses, data |
| Stop | `./loan.py down` | Data. Addresses change |
| Tear down | `./loan.py reset` on **every** machine, after Ctrl+C | Nothing, except the image |

After `down`, or a restart of Docker or the machine, another machine runs its same `join` again. The first machine runs
`host`, then `invite` again with the same ID, and that machine runs the new `join`.

`reset` on the first machine also removes the registry, so all other machines need `reset` before they join again. To
remove one organisation only, suspend it on the first machine; it takes effect within 10 minutes:

```bash
DX_REGISTRY_HOME=.state-registry ./registry.py suspend FINTECH-A     # bgv: .state-bgv-registry, cyber: .state-cyber-registry
```

### What each demo uses

The three are separate, so they can run side by side and be torn down one at a time.

| Demo | Compose project | Node console | Join service | Data folders |
|---|---|---|---|---|
| `loan.py` | `dxpartner` | 28182 | 28190 | `.state-partner`, `.state-registry` |
| `bgv.py` | `dxbgv` | 28282 | 28290 | `.state-bgv`, `.state-bgv-registry` |
| `cyber.py` | `dxcyber` | 28382 | 28390 | `.state-cyber`, `.state-cyber-registry` |

The ports listen on this machine only. To look inside a node, open `http://localhost:<node console port>` and sign in as
`admin@example.org` with the `admin_password` in the data folder's `state.json`. Never commit or share those folders.

### If something goes wrong

| You see | Do |
|---|---|
| `waiting for its address to start working` | Wait. It is normal for a few minutes |
| `still not reachable after 10 minutes` | On that machine: Ctrl+C, `down`, then the same `join` again |
| `already holds another node` | `reset` on that machine |
| `Not connected yet` | Wait for `Ready to exchange` in the `host` or `join` terminal |
| `This link is for another demo` | Run the command exactly as `invite` printed it |
| Addresses never resolve on your network | Set `DX_PARTNER_DNS` to a DNS server your network allows |

To run the registry and the nodes by hand, with files passed between them, see [`tunnel/README.md`](tunnel/README.md).

## On one machine

```bash
./demo.py run           # all use cases; exits non-zero on any failure
./demo.py screens       # step through them in a browser, as each of the two parties
```

| Command | Does |
|---|---|
| `demo.py run [use case ...]` | Starts the nodes if needed and runs the use cases (default: all) |
| `demo.py screens` | Starts the nodes with contracts ready and serves the screens until Ctrl+C |
| `demo.py up` | Starts the nodes with contracts ready, to look around in the consoles |
| `demo.py down` | Stops them and keeps their data |
| `demo.py reset` | Stops them and deletes their data and generated secrets |

These nodes (`DEMO-NODE-A` and `DEMO-NODE-B`) are separate from those used between machines: Compose project `dxdemo`,
console ports 28082 and 28083 (`DX_DEMO_PORT_A`, `DX_DEMO_PORT_B`), screens on 28090 (`DX_DEMO_PORT_SCREENS`), data in
`.state/`.

| Use case | Between |
|---|---|
| [`loan-files`](loan-files/README.md) | Bank and lending partner |
| [`background-verification`](background-verification/README.md) | Employer and verifier |
| [`cyber-assurance`](cyber-assurance/README.md) (preview) | Bank and vendor |

### The screens

The screens use the same folders and code as the command line. Steps run in order; "Start this use case again" goes back
to the first. They hold the nodes' credentials, so they listen on this machine only and need the key in the printed
address. Never put them behind a tunnel or proxy. Don't use `run` while someone is using the screens: both change the
same nodes.

The consoles are linked as `localhost` (node A) and `127.0.0.1` (node B) so that you can be signed in to both. The
console cannot be linked to a single record, so each step quotes the ID to look for.

Walk through the screens before each partner session: `run` does not exercise the page.

## Checking the kit

| Test | Covers |
|---|---|
| `./demo.py run` | The use cases on one machine |
| `./join_test.py loan`, `bgv` or `cyber` | `host`, `invite`, `join` and the commands, with three nodes |
| `./loopback_test.py` | The by-hand steps, and what a tunnel address lets through |

All run on one machine with no outside service; none of them exercises a real tunnel.

## What the demo is, and is not

The nodes run the **demo protocol** (`TSI_DX_NODE_PROTOCOL=demo`), not DPDP. It has one role, `PARTNER`; any listed,
active partner may call any other; contracts are agreed by invitation with plain JSON Schema; and a message is the record
itself. All signature, registry, contract and replay checks of the node apply. The registry is signed by a throw-away
key, and a DPDP node does not accept it, nor a demo node a DPDP registry. Masking matches a field by name wherever it is
in the record, inside lists and objects too.

A node set up with an earlier version of the demo cannot be carried over: run `reset` on every machine first.

## Adding a use case

This covers the one-machine demo. A demo between machines also needs a folder under `feeds/` and a command module in
`kit/` (see `kit/feed.py`).

Create `examples/demo/<name>/` with a `usecase.json`, the schemas and data it names, a `responses.json` if it has a
sync contract, and a README. `run` finds it by itself; no Java, database or other folder changes.

`usecase.json` holds `order` (place in the list), `title`, `description`, the screens' `party_names` and `labels` (field to words), `parties` (name to node `a` or `b`; node A may call node B
and be called by it), `contracts` and `steps`. Schemas describe the business record only.

| Contract field | Meaning |
|---|---|
| `id`, `name`, `sender`, `receiver` | The receiver authors the contract |
| `lane` | `async` or `sync`; `sync` also needs `response_schema` |
| `schema` | JSON Schema file for the record |
| `pii` | Field to `MASK`, `HASH` or `TOKENIZE`, matched by name at any depth |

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
