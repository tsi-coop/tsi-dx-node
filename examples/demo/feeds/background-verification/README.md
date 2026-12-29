# Background verification: an employer and its verifiers

An employer asks a verifier to check a candidate. The verifier returns the result, and the employer can later ask whether it still stands. Each side runs its own node on its own machine, and the data goes directly between them. **Synthetic data
only**: read [what partners need to know](../../tunnel/README.md#tell-partners-first) first.

| Machine | Node | Needs |
|---|---|---|
| Employer (first machine) | `EMPLOYER-NODE`, and the registry | Linux |
| Verifier | `VERIFIER-A` | |

Both need Docker with Compose, `openssl`, `python3`, a JDK, Maven and this repository on the same branch. Run everything
from `examples/demo/`.

## Set up

**1. Employer machine.** Leave this running:

```bash
./bgv.py host
```

Wait for `Ready as EMPLOYER-NODE`.

**2. Employer machine, second terminal:**

```bash
./bgv.py invite VERIFIER-A
```

It prints a `join` command. Send it privately: the first machine to use it owns that ID.

**3. Verifier machine.** Run the printed command and leave it running:

```bash
./bgv.py join https://….trycloudflare.com/join/…
```

**4.** Wait for `Ready to exchange` on both machines. A new tunnel address can take a few minutes to start working.
`./bgv.py members` shows who is in the network.

For another one, run `invite VERIFIER-B` and use its command on a third machine.

## Run

Use a second terminal on each machine.

| # | Who | Command |
|---|---|---|
| 1 | Employer | `./bgv.py send --name "Asha"` prints the request ID, such as `BGV-4821` |
| 2 | Verifier | `./bgv.py inbox` shows the request, with the ID number masked |
| 3 | Verifier | `./bgv.py verify BGV-4821`, or `discrepancy` or `unable`, each with an optional `--reason` |
| 4 | Employer | `./bgv.py inbox` shows the result |
| 5 | Employer | `./bgv.py ask BGV-4821` asks if the result still stands. The answer comes while you wait |
| 6 | Verifier | `./bgv.py withdraw BGV-4821` |
| 7 | Employer | `./bgv.py ask BGV-4821` now says it is not current |

With several verifiers, `send` goes to all of them, or to one with `--to VERIFIER-A`.

## Pause and resume

Press Ctrl+C in the `host` or `join` terminal. The containers keep running and keep their addresses. To resume, run
the same `host` or `join` command again.

`./bgv.py down` stops the containers and keeps the data. The addresses change after `down`, or after a restart of
Docker or the machine:

- Verifier: run the same `join` command again. Its new address is passed on by itself.
- Employer: run `host`, then `invite` again with the same ID, and run the new `join` command on that machine.

## Tear down

Press Ctrl+C in the `host` and `join` terminals, then on **each** machine:

```bash
./bgv.py reset
```

This removes this demo's containers, volumes and data. On the first machine it also removes the registry, so every
other machine needs `reset` too before it joins again. The other demos are not touched: each has its own containers,
folders and ports (28282 and 28290 on this one). The built image `tsi-dx-node:demo` stays; all demos share it.

To shut one node out without tearing down, on the first machine (it takes effect within 10 minutes):

```bash
DX_REGISTRY_HOME=.state-bgv-registry ./registry.py suspend VERIFIER-A
```

## If something goes wrong

| You see | Do |
|---|---|
| `waiting for its address to start working` | Wait. It is normal for a few minutes |
| `still not reachable after 10 minutes` | On that machine: Ctrl+C, `./bgv.py down`, then the same `join` again |
| `already holds another node` | `./bgv.py reset` on that machine |
| `Not connected yet` | Wait for `Ready to exchange` in the `host` or `join` terminal |
| Addresses never resolve on your network | Set `DX_PARTNER_DNS` to a DNS server your network allows |
