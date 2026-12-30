# Cyber assurance (preview)

A vendor and a bank exchange a small subset of the `tprm-protocol` 0.2 draft.

1. The vendor sends posture heartbeats with control results. Each says when the next is due.
2. The bank's application flags that the next heartbeat is overdue. The node does not.
3. The vendor sends an incident signal. Its contact phone is masked by the sending node.
4. The bank asks where one control stands, `backup.restore_verified`.

It also shows an unknown control result, an incident without a severity and a question without a control being refused.
All data is synthetic.

Run it from `examples/demo/` with `./demo.py run cyber-assurance`.

Between machines, one vendor reports to several banks: see the [feed guide](../feeds/cyber-assurance/README.md).

**This is a preview and MUST NOT be called tprm compatible** (plan DEMO-004). It has no tprm envelope, no signed
assurance records and no status rules; the control results are plain fields. The draft puts the phone at
`contact.phone`; here it is the top-level field `contact_phone`.

The heartbeats are sent by the walkthrough with fixed dates. No timer runs, and the overdue check is made "as of"
28 December 2026.
