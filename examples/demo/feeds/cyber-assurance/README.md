# Cyber assurance (preview): a bank and its vendors

A vendor reports its control results and incidents to a bank, and the bank asks where one control stands. A preview of third-party risk exchange: it is not tprm compatible. Each side runs its own node on its own machine, and the data goes directly between them. **Synthetic data
only**: read [what partners need to know](../../tunnel/README.md#tell-partners-first) first.

| Machine | Node | Needs |
|---|---|---|
| Bank (first machine) | `BANK-NODE`, and the registry | Linux |
| Vendor | `VENDOR-A` | |

Both need Docker with Compose, `openssl`, `python3`, a JDK, Maven and this repository on the same branch. Run everything
from `examples/demo/`.

## Set up

**1. Bank machine.** Leave this running:

```bash
./cyber.py host
```

Wait for `Ready as BANK-NODE`.

**2. Bank machine, second terminal:**

```bash
./cyber.py invite VENDOR-A
```

It prints a `join` command. Send it privately: the first machine to use it owns that ID.

**3. Vendor machine.** Run the printed command and leave it running:

```bash
./cyber.py join https://….trycloudflare.com/join/…
```

**4.** Wait for `Ready to exchange` on both machines. A new tunnel address can take a few minutes to start working.
`./cyber.py members` shows who is in the network.

For another one, run `invite VENDOR-B` and use its command on a third machine.

## Run

Use a second terminal on each machine.

| # | Who | Command |
|---|---|---|
| 1 | Vendor | `./cyber.py heartbeat --due 2` sends every control's result and promises the next within 2 minutes |
| 2 | Bank | `./cyber.py inbox` shows it, "on time" |
| 3 | Vendor | `./cyber.py incident --severity critical` |
| 4 | Vendor | `./cyber.py control encryption.at_rest fail` changes the vendor's own record; nothing is sent |
| 5 | Bank | `./cyber.py ask encryption.at_rest` gets `FAIL`. The vendor's node answers on its own |
| 6 | Bank | After 2 minutes with no new heartbeat, `./cyber.py inbox` shows "OVERDUE" and the incident, phone masked |

`./cyber.py control` on the vendor lists the control names. The bank's application notices a late heartbeat; the node
does not.

## Pause and resume

Press Ctrl+C in the `host` or `join` terminal. The containers keep running and keep their addresses. To resume, run
the same `host` or `join` command again.

`./cyber.py down` stops the containers and keeps the data. The addresses change after `down`, or after a restart of
Docker or the machine:

- Vendor: run the same `join` command again. Its new address is passed on by itself.
- Bank: run `host`, then `invite` again with the same ID, and run the new `join` command on that machine.

## Tear down

Press Ctrl+C in the `host` and `join` terminals, then on **each** machine:

```bash
./cyber.py reset
```

This removes this demo's containers, volumes and data. On the first machine it also removes the registry, so every
other machine needs `reset` too before it joins again. The other demos are not touched: each has its own containers,
folders and ports (28382 and 28390 on this one). The built image `tsi-dx-node:demo` stays; all demos share it.

To shut one node out without tearing down, on the first machine (it takes effect within 10 minutes):

```bash
DX_REGISTRY_HOME=.state-cyber-registry ./registry.py suspend VENDOR-A
```

## If something goes wrong

| You see | Do |
|---|---|
| `waiting for its address to start working` | Wait. It is normal for a few minutes |
| `still not reachable after 10 minutes` | On that machine: Ctrl+C, `./cyber.py down`, then the same `join` again |
| `already holds another node` | `./cyber.py reset` on that machine |
| `Not connected yet` | Wait for `Ready to exchange` in the `host` or `join` terminal |
| Addresses never resolve on your network | Set `DX_PARTNER_DNS` to a DNS server your network allows |
