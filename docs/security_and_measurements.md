# Security and measurements

Measured on the development PC (Intel 11th-generation laptop, family 6 model
140, Windows, Infineon SLB9670 TPM 2.0), November 2026. For how the system works
and its limits, see the [README](../README.md), sections 5, 6 and 10.

## Timings (20 sign-ins, `python scripts/benchmark.py`)

| Operation | Median | 95th percentile |
|---|---|---|
| PBKDF2, 600 000 rounds (Python) | 619 ms | 1214 ms |
| Challenge issue (authority) | 3.4 ms | 4.1 ms |
| TPM quote with PCRs | 308 ms | 391 ms |
| Groth16 proof (snarkjs command line, includes start-up) | 2312 ms | 4936 ms |
| Sign-in verification (quote and proof, authority) | 1673 ms | 2683 ms |

Not measured: network, ngrok, proving time in a browser, concurrent load. Measure
the first three of these on the deployed site before quoting an end-to-end time.

Verification is slow because the authority starts the snarkjs program for every
sign-in; most of the time is start-up. A long-running verifier would reduce it.

**On the earlier figure of 34.55 ms:** it is not comparable and should not be
cited. The earlier login path accepted `{"machine_verified": true}` instead of
verifying a proof, and starting snarkjs alone takes longer than that figure.

## The circuit

416 constraints (217 non-linear, 199 linear); one private input, one public
input, one public output. Phase 1 is the Perpetual Powers of Tau
(`ppot_0080_12.ptau`, SHA-256
`35e163120e724a60853d0dd76ec54037f7c7b00584392255f71a4341d5a05c50`). Phase 2
has a single contributor.

## The chaotic system (`python scripts/chaos_analysis.py`)

Lyapunov exponents, paper parameters and initial values:

| | L1 | L2 | L3 | L4 | L5 | L6 | Sum |
|---|---|---|---|---|---|---|---|
| Measured | 3.690 | 0.013 | -0.470 | -4.502 | -14.709 | -20.323 | -36.30 |
| Paper | 4.726 | 1.068 | -1.264 | -4.894 | -14.957 | -21.040 | -36.36 |

The sums agree, as they should for these equations. Only one measured exponent is
clearly positive (the second is close to zero), so these measurements support
**chaotic**, not hyperchaotic. The paper used Mathematica; the difference has not
been resolved.

Three NIST SP 800-22 tests on 200 000 raw bits (low byte of each coordinate,
every 50 steps; no hashing, no operating-system randomness), pass at p >= 0.01:

| Test | p-value |
|---|---|
| Frequency | 0.7339 |
| Block frequency | 0.2489 |
| Runs | 0.3545 |

This is three of the fifteen tests, on one trajectory. The paper reports all
fifteen; do not claim that for this implementation.

## What has been tested

- 108 automated tests: attack cases on the authority, TPM quote checks (including
  this PC's real TPM), the agent's refusal of other websites, real proofs, and
  the Frappe permission rules with Frappe replaced by a stand-in.
- A headless run of the browser script against the real Frappe-side code,
  authority, agent and TPM: link, setup, sign-in, wrong password refused.

**Not yet tested:** a real Frappe Cloud site, a real browser (including its
permission prompt for reaching the agent), email delivery, a second PC, and PCR
stability across a reboot.
