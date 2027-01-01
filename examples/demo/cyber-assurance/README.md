# Cyber assurance

A vendor sends its bank a heartbeat: where each control stands and when the next one is due. The bank sees at a glance
what is working, what is not and whether the vendor has gone quiet. All data is made up.

```
Vendor's system  --heartbeat every 6 hours, and at once on a failure-->  Bank's system  -->  dashboard
                 <--"where does this one control stand?"-------------
```

## Try it

You need Linux, Docker with Compose, `openssl` and `python3`. From `examples/demo/`:

```bash
docker pull tsicoop/tsi-dx-node:latest
DX_IMAGE=tsicoop/tsi-dx-node:latest ./demo.py screens
```

Open the address it prints, choose **Cyber assurance** and run the steps in order. To build the node from this checkout
instead, leave out `DX_IMAGE`; that also needs a JDK and Maven.

**Looking inside a node.** On the screens, the "Consoles" line under each demo has a link to each party's node. Click "Show sign-in" on the same line for the email and password. Both nodes use the same sign-in. It is generated on your machine, so it is not published anywhere.

`./demo.py down` stops the nodes and keeps their data. `./demo.py reset` deletes it.

The dashboard changes like this:

| Time | What happens | Dashboard |
|---|---|---|
| 03:00 | Scheduled heartbeat | ALL WORKING, 27 of 27 |
| 06:30 | A restore test fails and the vendor sends a heartbeat at once | ATTENTION NEEDED, 1 failing |
| 09:00 | Scheduled heartbeat; the patch check is past its time limit | ATTENTION NEEDED, 1 failing, 1 not checked |
| 16:00 | The 15:00 heartbeat has not arrived | NO HEARTBEAT |

**09:00.** Areas that need attention are open; the rest open on a click.

![Dashboard at 09:00: attention needed, one control failing and one not checked](images/dashboard-attention.png)

**16:00.** Silence is not shown as good news.

![Dashboard at 16:00: no heartbeat, the last known results greyed out](images/dashboard-no-heartbeat.png)

The walkthrough also sends an incident (contact phone masked by the sending node), asks where one control stands, and
shows badly formed messages being refused. All times are UTC, fixed in the sample files: no timer runs.

`./demo.py run cyber-assurance` does the same in the terminal.

The dashboard is worked out on the bank's side ([`kit/board.py`](../kit/board.py)), not by the node:

- A failing control shows as FAILING.
- A control past its `valid_until`, or left out of the heartbeat, shows as NOT CHECKED, never as OK.
- The worst result in an area is the area's status.
- Once `next_due_at` has passed with nothing newer, the dashboard shows NO HEARTBEAT.

To make it your own, change these files:

- [`controls.json`](controls.json): the areas and the 27 controls, chosen with RBI's NBFC Directions of 31 July 2026
  (Chapter V, Middle Layer) in mind. The mapping is this demo's reading, not an official checklist.
- [`data/`](data): the sample heartbeats.
- [`schemas/heartbeat.json`](schemas/heartbeat.json): the agreed format of a heartbeat.

The walkthrough checks each dashboard against the counts in `usecase.json`, so change those with the samples.

## With a partner

One vendor reports to several banks, each on its own machine. This version sends three controls by hand and prints text; it does not draw the dashboard yet. Follow the [two-machine setup](../README.md#between-machines) with `./cyber.py`, using `VENDOR-NODE` for the first
machine and `BANK-A` for the other. Then run, in a second terminal on each machine:

| # | Who | Command |
|---|---|---|
| 1 | Vendor | `./cyber.py heartbeat --due 2` sends every control to every bank and promises the next within 2 minutes |
| 2 | Bank | `./cyber.py inbox` shows it, "on time" |
| 3 | Vendor | `./cyber.py incident --severity critical --to BANK-A`; without `--to`, all banks |
| 4 | Vendor | `./cyber.py control encryption.at_rest fail` changes the vendor's own record |
| 5 | Bank | `./cyber.py ask encryption.at_rest` gets `FAIL` |
| 6 | Bank | After 2 minutes with no new heartbeat, `./cyber.py inbox` shows "OVERDUE" |

This is a demo, not for real use. The nodes run in test mode, so **mutual TLS is off**; production mode turns it on.
A signed heartbeat shows who sent it, not that it is true.

To take your own project live, a [common pack is planned](../README.md#your-own-use-case). It is not available yet.
