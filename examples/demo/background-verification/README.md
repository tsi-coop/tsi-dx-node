# Background verification

An employer and a verifier exchange records directly.

1. The employer sends a verification request. The candidate's ID number is masked by the sending node, so the verifier
   receives only the last four characters.
2. The verifier returns the result.
3. The employer asks whether that result is still current.

It also shows a malformed ID number, an outcome outside the agreed list and a question without a request number being
refused. All data is synthetic.

A real verifier would need the full ID number to check it. The demo follows the plan and masks it, to show masking;
decide what a verifier must receive before using this shape for real.

Run it from `examples/demo/` with `./demo.py run background-verification`. For the version between machines see the [background verification guide](../feeds/background-verification/README.md).
