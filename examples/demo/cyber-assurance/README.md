# Cyber assurance

A vendor and a bank exchange control results and incidents.

1. The vendor sends posture heartbeats with control results. Each says when the next is due.
2. The bank's application flags that the next heartbeat is overdue. The node does not.
3. The vendor sends an incident signal. Its contact phone is masked by the sending node.
4. The bank asks where one control stands, `backup.restore_verified`.

It also shows an unknown control result, an incident without a severity and a question without a control being refused.
All data is synthetic.

Run it from `examples/demo/` with `./demo.py run cyber-assurance`.

Between machines, one vendor reports to several banks: see the [feed guide](../feeds/cyber-assurance/README.md).

The heartbeats are sent by the walkthrough with fixed dates. No timer runs, and the overdue check is made "as of"
28 December 2026.
