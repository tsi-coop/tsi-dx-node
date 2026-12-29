# Demo between machines

Each partner runs one node on its own machine and exchanges synthetic data directly with another. The registry operator
(TSICOOP) publishes only the list of participants. This is the kit of plan section 2.3. It has been tested on one
machine with a stand-in for the tunnel; **it has not yet been run through Cloudflare or between two machines.**

## Tell partners first

- No TSICOOP server or database holds the exchanged data.
- Cloudflare ends the TLS connection, so it can read the traffic. Signatures prove who sent a message and that it was
  not changed; they do not hide it.
- Cloudflare offers quick tunnels for testing, with no uptime guarantee.
- **Synthetic data only.** The nodes run in test mode and the registry is signed by a demo key.
- While the tunnel is open, anyone who knows its address can send requests to the node's two peer addresses. The node
  refuses any that a listed partner did not sign. Close the tunnel when the session ends.

## What can be reached

The tunnel connects to a filtering proxy and to nothing else. The proxy forwards only `POST` to
`/api/admin/contracts` and `/api/admin/transfers` carrying the peer header. The console, sign-in and the client API stay
on the partner's machine.

Run the commands below from `examples/demo/`.

## The short way: one link per node

No files to copy. Run the commands from `examples/demo/`. The first machine needs Linux.

```bash
./partner.py host                                   # first machine: registry and the bank's node; leave running
./partner.py invite LENDER-NODE --role processor    # first machine, second terminal: prints a join command
./partner.py join https://….trycloudflare.com/join/…   # new machine: run what invite printed; leave running
./partner.py demo                                   # exchange everything again, on any running node
```

Each running node does its own side of every use case with every node it is paired with, so there is nothing else to
type. It prints what it sent and received, and `DONE` for each use case and peer.

- Run `invite` once per new node. A new `processor` is paired with the first machine's node. A new `fiduciary` is
  paired with the processors that have joined. `--with ID` chooses the pairs.
- **The link is the trust.** The first node to use it owns that ID, so send it privately. Compare the registry key
  fingerprint and the node key fingerprint that both sides print.
- The node looks up addresses at `1.1.1.1` and `8.8.8.8`. If your network blocks outside DNS, set `DX_PARTNER_DNS` to your
  own server.
- A node keeps its link: after a restart, run the same `join` again.
- **The first machine must stay on.** A registry snapshot lasts 24 hours. Its address survives stopping `host` with
  Ctrl+C, but not `tunnel stop`, `down`, or a restart of Docker or the machine. If it changes, run `invite` again for
  each node, with the same ID, and run the new `join` on that node.
- After `reset` on a node, invite it under a new ID: the others still hold contracts with the old one.

`./join_test.py` checks this on one machine with three nodes. The quick tunnels themselves are not exercised by it.

## One step at a time

The rest of this page does the same with files, keeping the registry operator and the partners apart.

## Registry operator

Needs `python3` and `openssl`.

```bash
./registry.py init                          # once: the signing key and .state-registry/public/trust-root.json
./registry.py add BANK-NODE.card.json       # one card from each partner
./registry.py add LENDER-NODE.card.json
./registry.py pair BANK-NODE LENDER-NODE    # fiduciary first, then its processor
./registry.py publish --every 900           # re-signs every 15 minutes, each snapshot valid for an hour
```

- Give each partner `trust-root.json` once, by a route they trust. Whoever controls that file controls whom the node
  trusts.
- Host `.state-registry/public/` on any web server. Never serve `private/`.
- `add` prints a key fingerprint: confirm it with the partner by another route. A changed key or role is refused without
  `--replace`. A new address with the same key, as after a quick tunnel restarts, needs no flag.
- `suspend ID` and `reinstate ID` take effect at the next `publish`.

## Partner

Needs Docker with Compose, `openssl`, `python3`, and a JDK and Maven to build the image (or set `DX_IMAGE`).
One side takes the `fiduciary` role and the other `processor`.

```bash
./partner.py init --node-id BANK-NODE --role fiduciary --trust-root trust-root.json
./partner.py up
./partner.py tunnel start
./partner.py card                                   # send the file it writes to the operator
./partner.py fetch https://.../registry.jws --every 60      # leave running, in its own terminal
```

Then, for each use case, naming your party and the other node's id:

```bash
./partner.py contracts loan-files --as bank --peer LENDER-NODE    # each side, then the first side once more
./partner.py run       loan-files --as bank --peer LENDER-NODE    # send and ask what your party does
./partner.py inbox     loan-files --as bank --peer LENDER-NODE    # what the other side sent you
```

| Use case | `fiduciary` plays | `processor` plays |
|---|---|---|
| `loan-files` | `bank` | `partner` |
| `background-verification` | `employer` | `verifier` |
| `cyber-assurance` | `bank` | `vendor` |

`contracts` is run by both sides: a side creates the agreements it receives and accepts the ones it was invited to, and
says what is still waiting. In a use case with a comparison (`loan-files`, `cyber-assurance`), run `inbox` after the
other side has run `run`.

When the session ends: `./partner.py tunnel stop`. `down` stops the node and keeps its data; `reset` deletes it.

### A stable address

A quick tunnel's address changes each time it starts, so send a new card and wait for the operator to publish. A named
tunnel under your own or a TSICOOP domain keeps one address: in Cloudflare, point its public hostname at
`http://proxy:8080`, then

```bash
DX_PARTNER_TUNNEL_TOKEN=... ./partner.py tunnel start
./partner.py card --url https://your-host
```

## What does not work between machines yet

- **The screens** (`demo.py screens`) show both parties and need both nodes on one machine.
- **Suspension steps** are skipped by `run`; the operator demonstrates them with `registry.py suspend`.

## Test it on one machine

```bash
./loopback_test.py     # two partner nodes, no tunnel, no outside service; exits non-zero on any failure
```
