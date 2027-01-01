# Loans

A lender and a fintech or lending partner exchange loan records directly, without a shared platform. Each sees what
was sent and received, and personal details are masked before they leave.

This page has two examples: **loan files and repayments** on one machine, and **loan approvals** between a bank and
its fintechs on separate machines.

```
Partner  --loan files (PAN and phone masked)-->  Bank
         <--repayments received----------------
         --"what is the balance on this loan?"-->
```

## Try it

You need Linux, Docker with Compose, `openssl` and `python3`. From `examples/demo/`:

```bash
docker pull tsicoop/tsi-dx-node:latest
DX_IMAGE=tsicoop/tsi-dx-node:latest ./demo.py run loan-files    # in the terminal
DX_IMAGE=tsicoop/tsi-dx-node:latest ./demo.py screens      # in a browser
```

To look inside either node, use the links on the "Consoles" line of the screens. Click "Show sign-in" on the same line for the email and password.

You will see:

1. The partner sends loan files. The bank holds only the last four characters of the PAN and phone.
2. The bank sends the repayments it received. The partner compares them with its own collections and finds one amount
   that differs and one repayment the bank has not received.
3. The partner asks for the outstanding balance on a loan.
4. A loan file with a bad PAN and a request without a loan number are refused.
5. The partner is suspended in the registry, cut off in both directions, then reinstated.

One message carries one loan. The demo does the reconciliation, not the node.

## With a partner

**Loan approvals:** fintechs send applications and the bank approves or rejects each one. Follow the [two-machine setup](../README.md#between-machines) with `./loan.py`, using `BANK-NODE` for the first
machine and `FINTECH-A` for the other. Then run, in a second terminal on each machine:

| # | Who | Command |
|---|---|---|
| 1 | Fintech | `./loan.py send --amount 250000 --name "Asha"` |
| 2 | Bank | `./loan.py inbox` shows the application and its ID, with PAN and phone masked |
| 3 | Bank | `./loan.py approve FINTECH-A-XXXXXX` (`--amount`), or `reject ID --reason "income too low"` |
| 4 | Fintech | `./loan.py inbox` shows the decision |

This is a demo with made-up data, not for real use. The nodes run in test mode, so **mutual TLS is off**; production
mode turns it on. The demo does not make or check a credit decision.

To take your own project live, a [common pack is planned](../README.md#your-own-use-case). It is not available yet.
