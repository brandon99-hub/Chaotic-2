"""
Sign-in timings on this machine, step by step, for the report.

    python scripts/benchmark.py                 # 50 sign-ins after 3 warm-up runs
    python scripts/benchmark.py --runs 20

Needs scripts/setup_snark.ps1 to have been run, Node with snarkjs, and this PC's
TPM. Uses a temporary SQLite database and a temporary TPM key file; nothing in
.env, the real database or the installed agent is touched. Raw samples and
summaries are written to build/benchmarks/pc-<time>.json.

Proofs are made with the snarkjs command line and the key derivation with
Python's hashlib, so the browser's own times differ; those are measured in the
browser (see docs/security_and_measurements.md). The browser's two OPRF steps
(blind, unblind) run in node and are left out of the timings, because starting
node each time would swamp them; the authority's OPRF step is in "challenge".
"""

import argparse
import json
import os
import secrets
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(Path(__file__).resolve().parent)]

from bench_stats import machine_info, summarise  # noqa: E402

BENCH_PIN = "benchmark-pin"    # typed by the script; the time a person takes is not measured

STEPS = {
    "challenge": "Challenge issue + OPRF evaluation (authority)",
    "kdf": "PBKDF2, 600 000 rounds (Python hashlib)",
    "quote": "TPM quote with PCRs and PIN (this PC's TPM)",
    "prove": "Groth16 proof (snarkjs command line)",
    "verify_quote": "  part: quote check (authority)",
    "verify_proof_cli": "  part: proof check, snarkjs command line",
    "verify_proof_warm": "  part: proof check, long-running verifier",
    "login": "Sign-in verification (authority, as deployed)",
    "total": "Whole sign-in on this PC (sum of the above)",
}


def timed(action):
    started = time.perf_counter()
    result = action()
    return (time.perf_counter() - started) * 1000, result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=50)
    parser.add_argument("--warmup", type=int, default=3)
    arguments = parser.parse_args()

    folder = Path(tempfile.mkdtemp(prefix="chaotic-bench-"))
    os.environ.update({
        "DATABASE_URL": f"sqlite:///{(folder / 'bench.db').as_posix()}",
        "CHAOTIC_API_KEY": secrets.token_urlsafe(48),
        "CHAOTIC_SITE_ORIGIN": "https://erp.example.test",
        "CHAOTIC_DATA_DIR": str(folder / "data"),
    })
    sys.path[:0] = [str(ROOT / "backend"), str(ROOT), str(ROOT / "agent")]

    import zksnark_utils
    from auth_service import AuthService
    from bench_prover import PersistentVerifier, prove
    from database import Base, engine
    import oprf_browser
    from protocol import binding
    from quote_verifier import verify_quote
    from server import TpmQuoter
    from settings import load_settings

    Base.metadata.create_all(bind=engine)
    settings = load_settings()
    service = AuthService(settings, zksnark_utils.verify_proof)
    quoter = TpmQuoter(folder / "key.json")
    warm_verifier = PersistentVerifier(workers=1)
    user, password = "bench@example.test", "benchmark password"

    # Enrol once (not measured), keeping the PCR baseline for the quote check.
    blinded = oprf_browser.blind(password)
    issued = service.new_challenge(user, "enroll", blinded=blinded["blinded"])
    secret = oprf_browser.derive(password, blinded, issued)
    value = binding("enroll", user, settings.site_origin, issued["challenge"])
    quote = quoter.quote(value, BENCH_PIN, new_key=True)      # a temporary PIN key
    public_area = bytes.fromhex(quote["public"])
    baseline = verify_quote(quote, public_area=public_area, qualifying_data=value, baseline=None)
    proof, signals = prove(secret, issued["binding_field"])
    service.enroll(issued["challenge_id"], proof, signals, quote, "bench")

    samples = {name: [] for name in STEPS}
    total_runs = arguments.warmup + arguments.runs
    print(f"{total_runs} sign-ins ({arguments.warmup} warm-up, not counted)...", flush=True)
    for run in range(total_runs):
        service._recent.clear()                 # not measuring the rate limiter
        took = {}
        blinded = oprf_browser.blind(password)                      # not timed (node start-up)
        took["challenge"], issued = timed(
            lambda: service.new_challenge(user, "login", blinded=blinded["blinded"]))
        output = oprf_browser.unblind(password, blinded, issued["evaluated"])   # not timed
        took["kdf"], secret = timed(lambda: oprf_browser.stretch(
            output, issued["salt"], issued["kdf_iterations"]))
        value = binding("login", user, settings.site_origin, issued["challenge"])
        took["quote"], quote = timed(lambda: quoter.quote(value, BENCH_PIN))
        took["prove"], (proof, signals) = timed(lambda: prove(secret, issued["binding_field"]))

        # The parts of the authority's check, timed on their own.
        took["verify_quote"], _ = timed(lambda: verify_quote(
            quote, public_area=public_area, qualifying_data=value, baseline=baseline))
        took["verify_proof_cli"], ok_cli = timed(lambda: zksnark_utils.verify_proof(proof, signals))
        took["verify_proof_warm"], ok_warm = timed(lambda: warm_verifier(proof, signals))
        if not (ok_cli and ok_warm):
            raise SystemExit("a valid proof was rejected; benchmark stopped")

        took["login"], result = timed(lambda: service.login(issued["challenge_id"], proof, signals, quote))
        if not result.get("success"):
            raise SystemExit(f"sign-in failed: {result}")
        took["total"] = sum(took[name] for name in ("challenge", "kdf", "quote", "prove", "login"))

        if run >= arguments.warmup:
            for name, value_ms in took.items():
                samples[name].append(value_ms)
        print(f"  run {run + 1}/{total_runs}: total {took['total']:.0f} ms", flush=True)
    warm_verifier.close()

    summaries = {name: summarise(values) for name, values in samples.items()}
    machine = machine_info()
    print(f"\n{machine['cpu']}, {machine['logical_cpus']} logical CPUs, {machine['ram_gb']} GB, "
          f"{machine['os']}, mains power: {machine['on_mains_power']}")
    print(f"{'':50s} {'median':>9s} {'p95':>9s} {'p99':>9s} {'stdev':>8s}")
    for name, label in STEPS.items():
        s = summaries[name]
        print(f"  {label:48s} {s['median']:9.1f} {s['p95']:9.1f} {s['p99']:9.1f} {s['stdev']:8.1f}")
    print("Not measured here: network, ngrok, the browser's own key derivation and proving.")

    out_dir = ROOT / "build" / "benchmarks"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"pc-{datetime.now():%Y%m%d-%H%M%S}.json"
    out.write_text(json.dumps({
        "kind": "pc", "when": datetime.now().isoformat(timespec="seconds"), "machine": machine,
        "runs": arguments.runs, "warmup": arguments.warmup, "labels": STEPS,
        "summary_ms": summaries, "samples_ms": samples,
    }, indent=1))
    print(f"Saved {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
