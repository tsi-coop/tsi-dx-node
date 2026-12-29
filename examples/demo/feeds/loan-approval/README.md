# Loan approvals: a bank and its fintechs

Fintechs send loan applications to a bank. The bank approves or rejects each one. Each side runs its own node on its own machine, and the data goes directly between them. **Synthetic data
only**: read [what partners need to know](../../tunnel/README.md#tell-partners-first) first.

| Machine | Node | Needs |
|---|---|---|
| Bank (first machine) | `BANK-NODE`, and the registry | Linux |
| Fintech | `FINTECH-A` | |

Both need Docker with Compose, `openssl`, `python3`, a JDK, Maven and this repository on the same branch. Run everything
from `examples/demo/`.

## Set up

**1. Bank machine.** Leave this running:

```bash
./loan.py host
```

Wait for `Ready as BANK-NODE`.

**2. Bank machine, second terminal:**

```bash
./loan.py invite FINTECH-A
```

It prints a `join` command. Send it privately: the first machine to use it owns that ID.

**3. Fintech machine.** Run the printed command and leave it running:

```bash
./loan.py join https://….trycloudflare.com/join/…
```

**4.** Wait for `Ready to exchange` on both machines. A new tunnel address can take a few minutes to start working.
`./loan.py members` shows who is in the network.

For another one, run `invite FINTECH-B` and use its command on a third machine.

## Run

Use a second terminal on each machine.

| # | Who | Command |
|---|---|---|
| 1 | Fintech | `./loan.py send --amount 250000 --name "Asha"` |
| 2 | Bank | `./loan.py inbox` shows the application and its ID, with PAN and phone masked |
| 3 | Bank | `./loan.py approve FINTECH-A-XXXXXX` (`--amount`), or `reject … --reason "income too low"` |
| 4 | Fintech | `./loan.py inbox` shows the decision |

## Pause and resume

Press Ctrl+C in the `host` or `join` terminal. The containers keep running and keep their addresses. To resume, run
the same `host` or `join` command again.

`./loan.py down` stops the containers and keeps the data. The addresses change after `down`, or after a restart of
Docker or the machine:

- Fintech: run the same `join` command again. Its new address is passed on by itself.
- Bank: run `host`, then `invite` again with the same ID, and run the new `join` command on that machine.

## Tear down

Press Ctrl+C in the `host` and `join` terminals, then on **each** machine:

```bash
./loan.py reset
```

This removes this demo's containers, volumes and data. On the first machine it also removes the registry, so every
other machine needs `reset` too before it joins again. The other demos are not touched: each has its own containers,
folders and ports (28182 and 28190 on this one). The built image `tsi-dx-node:demo` stays; all demos share it.

To shut one node out without tearing down, on the first machine (it takes effect within 10 minutes):

```bash
DX_REGISTRY_HOME=.state-registry ./registry.py suspend FINTECH-A
```

## If something goes wrong

| You see | Do |
|---|---|
| `waiting for its address to start working` | Wait. It is normal for a few minutes |
| `still not reachable after 10 minutes` | On that machine: Ctrl+C, `./loan.py down`, then the same `join` again |
| `already holds another node` | `./loan.py reset` on that machine |
| `Not connected yet` | Wait for `Ready to exchange` in the `host` or `join` terminal |
| Addresses never resolve on your network | Set `DX_PARTNER_DNS` to a DNS server your network allows |
