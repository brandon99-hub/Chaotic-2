# Security and measurements

Measured on 7 December 2026. The full write-up with charts is the Word report
[Chaotic_benchmark_report.docx](Chaotic_benchmark_report.docx); raw samples are in
[benchmarks/](benchmarks/). For how the system works and its limits, see the
[README](../README.md). The November figures (PBKDF2 619 ms, proof 2312 ms,
verification 1673 ms) are replaced by these: they were taken on a busier PC and
were about twice as slow.

**Machine:** Intel Core i7-1185G7 (4 logical CPUs), 31.7 GB RAM, Windows 11, on
mains power, Infineon SLB9670 TPM 2.0, Python 3.11.9, Node 22.14.0.
**Statistics:** median and nearest-rank percentiles (`scripts/bench_stats.py`).

## 1. One sign-in on this PC (`python scripts/benchmark.py --runs 50`)

Real TPM, real proofs, temporary database; 3 warm-up sign-ins discarded, then 50
measured. Two runs, 15 minutes apart (`benchmarks/pc-20261207-*.json`).

| Step | Median, run 1 | Median, run 2 | p95, run 2 | p99, run 2 |
|---|---|---|---|---|
| Challenge issue (authority) | 2.1 ms | 1.9 ms | 2.7 ms | 2.9 ms |
| PBKDF2, 600 000 rounds (Python) | 359 ms | 330 ms | 416 ms | 440 ms |
| TPM quote with PCRs | 305 ms | 306 ms | 353 ms | 360 ms |
| Groth16 proof (snarkjs command line) | 1020 ms | 988 ms | 1183 ms | 1209 ms |
| Sign-in check by the authority, as deployed | 825 ms | 792 ms | 995 ms | 1024 ms |
| - of which TPM quote check | 0.2 ms | 0.2 ms | 0.3 ms | 0.4 ms |
| - of which proof check (snarkjs per check) | 797 ms | 766 ms | 987 ms | 1088 ms |
| Proof check in a long-running verifier (prototype) | 17 ms | 15 ms | 35 ms | 52 ms |
| **Whole sign-in, sum of steps** | **2624 ms** | **2434 ms** | 2858 ms | 2936 ms |

Every step's median agrees between runs within 8 %. Almost all of the
authority's time is starting snarkjs: the same proof is checked in about 15 ms
by a verifier that stays running (`scripts/verify_worker.js`). Production still
starts snarkjs per check.

## 2. Real browser on Frappe Cloud

Chrome 158 on the same PC, https://chaotic.frappe.cloud/login, authority reached
through ngrok. Timing is recorded by `chaotic.js` when switched on in the Auth
Benchmarks page (Desk). 12 sign-ins: 11 with the circuit files cached, 1 that
downloaded them (`benchmarks/browser-20261207-1453.json`).

| Step | Median (11 cached) | p95 | First visit (1) |
|---|---|---|---|
| Challenge request (browser, Frappe Cloud, ngrok, authority) | 2263 ms | 2427 ms | 2519 ms |
| TPM quote from the PC agent | 339 ms | 431 ms | 460 ms |
| PBKDF2 in WebCrypto | 265 ms | 320 ms | 112 ms |
| Groth16 proof in the browser (WASM) | 472 ms | 637 ms | 2402 ms |
| Sign-in request (Frappe Cloud, ngrok, authority check) | 4125 ms | 4465 ms | 2701 ms |
| **Whole sign-in** | **7374 ms** | **7751 ms** | 8194 ms |

Circuit files: `auth.wasm` 1.6 MB, `auth.zkey` 183 KB; downloading them adds
about 2 s to the first proof. The first-visit sign-in used DevTools phone
emulation on the same PC, without CPU throttling.

**Where the time goes.** Work on the PC (quote, key derivation, proof) is about
1.1 s. The two requests take about 6.4 s; the authority's own share of those is
about 0.8 s. The rest is network:

| Leg, measured from this PC with curl (median of 6) | Time |
|---|---|
| PC to authority directly | 11 ms |
| PC to Frappe Cloud (`/api/method/ping`) | 571 ms |
| PC to authority through ngrok, new connection each time | 2240 ms |
| PC to authority through ngrok, connection reused | about 1050 ms |

The ngrok endpoint is in AWS Mumbai (3.6.115.64), so every call from Frappe Cloud
to the authority travels there and back to this PC. The site opens a new
connection for every call (`requests.request` in `api.py`), which costs about
0.9 s more per call than a reused one. The challenge request is almost entirely
this; the sign-in request is this plus the 0.8 s check. On a real deployment,
with the authority next to the site, these legs would be milliseconds.

The browser's proof (472 ms) is faster than the snarkjs command line (988 ms)
because the browser does not start a new program each time.

## 3. Load on the authority (`python scripts/load_test.py`)

The real authority (uvicorn, SQLite) on 127.0.0.1; 50 accounts with simulated
TPMs; proofs made before each batch so only the authority is measured. Every
request succeeded (`benchmarks/load-20261207-110350.json`).

| Users at once | Sign-ins | As deployed: per second | median | p95 | Long-running verifier: per second | median | p95 |
|---|---|---|---|---|---|---|---|
| 1 | 20 | 0.95 | 853 ms | 1932 ms | 27.1 | 35 ms | 45 ms |
| 5 | 20 | 1.96 | 2364 ms | 2939 ms | 27.0 | 143 ms | 217 ms |
| 10 | 30 | 1.85 | 4508 ms | 7152 ms | 38.4 | 190 ms | 595 ms |
| 25 | 75 | 2.06 | 11.0 s | 16.5 s | 39.0 | 520 ms | 691 ms |
| 50 | 100 | 2.01 | 21.9 s | 34.6 s | 30.3 | 1372 ms | 1840 ms |

As deployed the authority completes about 2 sign-ins a second on this 4-CPU PC,
whatever the number of users; extra users wait in line. With a long-running
verifier (one per CPU) it completes 27-39 a second.

The challenge route alone handles 95-200 requests a second (median 6-60 ms; p95
up to 2.2 s at 50 users at once). The per-user limit works: of 25 challenges for
one user within a minute, 20 were issued and 5 refused with 429.

## 4. What these numbers do not show

- One PC, one TPM, one browser, one day. Other hardware will differ.
- The load test uses SQLite and simulated TPMs; a real deployment uses
  PostgreSQL, and each client's own TPM quote (about 0.3 s) is not on the server.
- The live figures depend on ngrok's free tier and its routing through Mumbai.
- No comparison with other sign-in methods is made: no such system was measured
  on this hardware.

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

139 automated tests (137 pass, 2 skip without jinja2 in the virtual environment):
42 on the authority's routes and attack cases (replay, wrong password, mock proof,
answer to another challenge, quote for another site, changed PCR, revoked device,
rate limit, unsafe settings), 17 on TPM quote checks (including this PC's real
TPM), 20 on the agent (refusal of other websites), 16 on the Frappe permission
rules, 4 real proofs, 15 installer, 14 consistency, 7 chaos, 4 statistics.

The full sign-in has been run on the real Frappe Cloud site in Chrome.
**Not yet tested:** email delivery, a second PC, and PCR stability across a
reboot.
