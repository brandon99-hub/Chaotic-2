"""
Measured timings on this machine, for the report.

    python scripts/benchmark.py            # after scripts/setup_snark.ps1

Uses a temporary SQLite database; nothing in .env is touched. Proofs are made
with the snarkjs command line, so browser proving time will differ and has to be
measured in a browser.
"""

import hashlib
import json
import os
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = 20


def timed(action):
    started = time.perf_counter()
    result = action()
    return (time.perf_counter() - started) * 1000, result


def report(label, samples):
    ordered = sorted(samples)
    p95 = ordered[max(0, round(0.95 * len(ordered)) - 1)]
    print(f"  {label:46s} median {statistics.median(ordered):9.1f} ms   p95 {p95:9.1f} ms")


def main():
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
    from database import Base, engine
    from protocol import KDF_ITERATIONS, binding
    from server import TpmQuoter
    from settings import load_settings

    Base.metadata.create_all(bind=engine)
    settings = load_settings()
    service = AuthService(settings, zksnark_utils.verify_proof)
    quoter = TpmQuoter(folder / "key.json")
    wasm, zkey = ROOT / "build" / "auth_js" / "auth.wasm", ROOT / "keys" / "auth_proving_key.zkey"

    def prove(secret, challenge):
        (folder / "input.json").write_text(json.dumps({"X": str(secret), "challenge": challenge}))
        subprocess.run(
            [zksnark_utils.snarkjs_command(), "groth16", "fullprove", str(folder / "input.json"),
             str(wasm), str(zkey), str(folder / "proof.json"), str(folder / "public.json")],
            check=True, capture_output=True, timeout=300,
        )
        return (json.loads((folder / "proof.json").read_text()),
                json.loads((folder / "public.json").read_text()))

    timings = {name: [] for name in ("kdf", "challenge", "quote", "prove", "enroll", "login")}
    secret = 0
    for run in range(RUNS + 1):                 # the first run enrols
        purpose = "enroll" if run == 0 else "login"
        user = "bench@example.test"
        service._recent.clear()                 # not measuring the rate limiter
        challenge_ms, issued = timed(lambda: service.new_challenge(user, purpose))
        kdf_ms, key = timed(lambda: hashlib.pbkdf2_hmac(
            "sha256", b"benchmark password", bytes.fromhex(issued["salt"]), KDF_ITERATIONS, 32))
        secret = int.from_bytes(key, "big") % (2**253)
        value = binding(purpose, user, settings.site_origin, issued["challenge"])
        quote_ms, quote = timed(lambda: quoter.quote(value, create=purpose == "enroll"))
        prove_ms, (proof, signals) = timed(lambda: prove(secret, issued["binding_field"]))

        arguments = (issued["challenge_id"], proof, signals, quote)
        if purpose == "enroll":
            service.enroll(*arguments, "bench")
            continue
        login_ms, _ = timed(lambda: service.login(*arguments))
        for name, value_ms in (("kdf", kdf_ms), ("challenge", challenge_ms), ("quote", quote_ms),
                               ("prove", prove_ms), ("login", login_ms)):
            timings[name].append(value_ms)

    print(f"{platform.system()} {platform.release()}, {platform.processor()}, {RUNS} sign-ins")
    report("PBKDF2, 600k iterations (hashlib)", timings["kdf"])
    report("Challenge issue (authority)", timings["challenge"])
    report("TPM quote with PCRs (this PC's TPM)", timings["quote"])
    report("Groth16 proof (snarkjs CLI, includes start-up)", timings["prove"])
    report("Login verification (quote + proof, authority)", timings["login"])
    print("Not measured: network, browser proving time, concurrent load.")


if __name__ == "__main__":
    main()
