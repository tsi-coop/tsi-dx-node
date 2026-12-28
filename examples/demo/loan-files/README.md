# Loan files and repayment reconciliation

A lending partner and a bank exchange records directly.

1. The partner sends loan files. The borrower's PAN and phone are masked by the sending node, so the bank holds only the
   last four characters.
2. The bank sends the repayments it received. The partner compares them with its own collections; the sample data holds
   one amount that differs and one repayment the bank has not received.
3. The partner asks for the outstanding balance on a loan.

It also shows a loan file with a bad PAN and a request without a loan number being refused, and the partner being
suspended in the registry, cut off in both directions, then reinstated.

One message carries one loan, because the node masks top-level fields only: a list of loans would travel unmasked.
The reconciliation is done by the demo, not the node; the node only carries the records. All data is synthetic.
