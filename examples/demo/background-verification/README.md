# Background verification

An employer asks a verifier to check a candidate. The request and result go directly between them, and the employer
can later ask whether the result still stands, without waiting for a new report.

```
Employer  --request (ID number masked)-->  Verifier
          <--result----------------------
          --"is it still current?"------>
```

## Try it

You need Linux, Docker with Compose, `openssl` and `python3`. From `examples/demo/`:

```bash
docker pull tsicoop/tsi-dx-node:latest
DX_IMAGE=tsicoop/tsi-dx-node:latest ./demo.py run background-verification    # in the terminal
DX_IMAGE=tsicoop/tsi-dx-node:latest ./demo.py screens      # in a browser
```

To look inside either node, use the links on the "Consoles" line of the screens. Click "Show sign-in" on the same line for the email and password.

You will see:

1. The employer sends a verification request. The verifier receives only the last four characters of the ID number.
2. The verifier returns the result.
3. The employer asks whether that result is still current.
4. A malformed ID number, an outcome outside the agreed list and a question without a request number are refused.

## With a partner

One employer can work with several verifiers. Follow the [two-machine setup](../README.md#between-machines) with `./bgv.py`, using `EMPLOYER-NODE` for the first
machine and `VERIFIER-A` for the other. Then run, in a second terminal on each machine:

| # | Who | Command |
|---|---|---|
| 1 | Employer | `./bgv.py send --name "Asha"` prints the request ID, such as `BGV-4821`. `--to VERIFIER-A` sends to one |
| 2 | Verifier | `./bgv.py inbox` shows the request, with the ID number masked |
| 3 | Verifier | `./bgv.py verify BGV-4821`, or `discrepancy` or `unable`, each with an optional `--reason` |
| 4 | Employer | `./bgv.py inbox` shows the result |
| 5 | Employer | `./bgv.py ask BGV-4821` asks if the result still stands |
| 6 | Verifier | `./bgv.py withdraw BGV-4821` |
| 7 | Employer | `./bgv.py ask BGV-4821` now says it is not current |

This is a demo with made-up data, not for real use. The nodes run in test mode, so **mutual TLS is off**; production
mode turns it on. A real verifier would need
the full ID number to check it. The demo masks it to show masking; decide what a verifier must receive before using
this shape for real.

To take your own project live, a [common pack is planned](../README.md#your-own-use-case). It is not available yet.
