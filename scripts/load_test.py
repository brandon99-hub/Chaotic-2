"""
Load on the authority: many sign-ins at the same time.

    python scripts/load_test.py                       # both verifiers, levels 1,5,10,25,50
    python scripts/load_test.py --verifier cli --levels 1,10

Starts the real authority (scripts/load_server.py) on 127.0.0.1 with a temporary
SQLite database and a random API key, enrols test accounts whose devices are
simulated TPMs, then sends batches of valid sign-ins over HTTP at rising
concurrency. Proofs are made before each batch is sent, so only the authority's
work is timed. The PC's real TPM is not used (its cost is on the user's PC and
is measured by scripts/benchmark.py).

Results go to build/benchmarks/load-<time>.json.
"""

import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "backend"), str(ROOT / "backend" / "tests")]

from bench_prover import prove  # noqa: E402
from bench_stats import machine_info, summarise  # noqa: E402
from protocol import SNARK_FIELD, binding  # noqa: E402
from sim_tpm import SimulatedTpm  # noqa: E402

ORIGIN = "https://erp.example.test"
PORT = 8199
PROVERS = max(2, (os.cpu_count() or 4) - 1)


class Authority:
    def __init__(self, verifier):
        self.folder = Path(tempfile.mkdtemp(prefix=f"chaotic-load-{verifier}-"))
        self.key = secrets.token_urlsafe(48)
        environment = {
            **os.environ,
            "DATABASE_URL": f"sqlite:///{(self.folder / 'load.db').as_posix()}",
            "CHAOTIC_API_KEY": self.key,
            "CHAOTIC_SITE_ORIGIN": ORIGIN,
            "CHAOTIC_DATA_DIR": str(self.folder / "data"),
        }
        self.log = open(self.folder / "server.log", "w")
        self.process = subprocess.Popen(
            [sys.executable, str(HERE / "load_server.py"), "--port", str(PORT), "--verifier", verifier],
            env=environment, stdout=self.log, stderr=subprocess.STDOUT)
        self.base = f"http://127.0.0.1:{PORT}"
        self._local = threading.local()
        for _ in range(120):
            try:
                if self.get("/api/health").status_code == 200:
                    return
            except requests.ConnectionError:
                pass
            if self.process.poll() is not None:
                raise SystemExit(f"authority did not start; see {self.folder / 'server.log'}")
            time.sleep(0.5)
        raise SystemExit("authority did not answer in time")

    def _session(self):
        if not hasattr(self._local, "session"):
            self._local.session = requests.Session()
            self._local.session.headers["X-Chaotic-Key"] = self.key
        return self._local.session

    def get(self, path):
        return self._session().get(self.base + path, timeout=300)

    def post(self, path, body):
        return self._session().post(self.base + path, json=body, timeout=300)

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self.log.close()


class Account:
    def __init__(self, number):
        self.user = f"load{number:03d}@example.test"
        self.tpm = SimulatedTpm()
        self.secret = secrets.randbelow(SNARK_FIELD - 1) + 1

    def answer(self, authority, purpose):
        """A valid answer to a fresh challenge (made before it is timed)."""
        issued = authority.post("/api/challenge", {"user": self.user, "purpose": purpose}).json()
        if not issued.get("success"):
            raise RuntimeError(f"challenge refused: {issued}")
        proof, signals = prove(self.secret, issued["binding_field"])
        value = binding(purpose, self.user, ORIGIN, issued["challenge"])
        return {"challenge_id": issued["challenge_id"], "proof": proof, "public_signals": signals,
                "quote": self.tpm.quote(value), "label": "load test"}


def timed_post(authority, path, body):
    started = time.perf_counter()
    try:
        response = authority.post(path, body)
        status = response.status_code
        ok = status == 200 and response.json().get("success") is True
    except requests.RequestException:
        status, ok = "connection_error", False
    return (time.perf_counter() - started) * 1000, status, ok


def fire(authority, path, bodies, concurrency):
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(lambda body: timed_post(authority, path, body), bodies))
    wall = time.perf_counter() - started
    latencies = [ms for ms, _, ok in results if ok]
    statuses = {}
    for _, status, ok in results:
        if not ok:
            statuses[str(status)] = statuses.get(str(status), 0) + 1
    return {
        "concurrency": concurrency, "requests": len(bodies), "succeeded": len(latencies),
        "failed_by_status": statuses, "wall_s": round(wall, 3),
        "throughput_per_s": round(len(latencies) / wall, 3) if wall else None,
        "latency_ms": summarise(latencies) if latencies else None,
    }


def run_verifier(verifier, levels, accounts_wanted):
    print(f"\n== verifier: {verifier} ==", flush=True)
    authority = Authority(verifier)
    try:
        accounts = [Account(i) for i in range(accounts_wanted)]
        print(f"enrolling {len(accounts)} accounts...", flush=True)
        with ThreadPoolExecutor(PROVERS) as pool:
            for result in pool.map(lambda a: authority.post("/api/enroll", a.answer(authority, "enroll")).json(),
                                   accounts):
                if not result.get("success"):
                    raise SystemExit(f"enrolment failed: {result}")

        results = {"login": [], "challenge": []}
        for level in levels:
            batch = min(100, max(20, 3 * level))
            # Prepare: fresh challenges and proofs, round-robin over the accounts.
            # Login challenges live 120 s, so each batch is used straight away.
            started = time.perf_counter()
            with ThreadPoolExecutor(PROVERS) as pool:
                bodies = list(pool.map(lambda i: accounts[i % len(accounts)].answer(authority, "login"),
                                       range(batch)))
            print(f"  level {level}: {batch} answers prepared in {time.perf_counter() - started:.0f} s; sending",
                  flush=True)
            outcome = fire(authority, "/api/login", bodies, level)
            results["login"].append(outcome)
            lat = outcome["latency_ms"] or {}
            print(f"    sign-ins: {outcome['succeeded']}/{outcome['requests']} ok, "
                  f"{outcome['throughput_per_s']}/s, median {lat.get('median', 0):.0f} ms, "
                  f"p95 {lat.get('p95', 0):.0f} ms, failures {outcome['failed_by_status']}", flush=True)

            # The cheap route, with distinct (unknown) users so the per-user limit is not hit.
            bodies = [{"user": f"c{level}-{i}-{secrets.token_hex(4)}@example.test", "purpose": "login"}
                      for i in range(max(200, 10 * level))]
            outcome = fire(authority, "/api/challenge", bodies, level)
            results["challenge"].append(outcome)
            lat = outcome["latency_ms"] or {}
            print(f"    challenges: {outcome['throughput_per_s']}/s, median {lat.get('median', 0):.1f} ms, "
                  f"p95 {lat.get('p95', 0):.1f} ms", flush=True)

        # The per-user limit: 25 challenges for one user inside a minute.
        bodies = [{"user": "limit@example.test", "purpose": "login"}] * 25
        results["rate_limit"] = fire(authority, "/api/challenge", bodies, 1)
        print(f"  rate limit: {results['rate_limit']['succeeded']} of 25 allowed, "
              f"refused {results['rate_limit']['failed_by_status']}", flush=True)
        return results
    finally:
        authority.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verifier", choices=("cli", "warm", "both"), default="both")
    parser.add_argument("--levels", default="1,5,10,25,50")
    parser.add_argument("--accounts", type=int, default=50)
    arguments = parser.parse_args()
    levels = [int(level) for level in arguments.levels.split(",")]
    verifiers = ("cli", "warm") if arguments.verifier == "both" else (arguments.verifier,)

    machine = machine_info()
    print(f"{machine['cpu']}, {machine['logical_cpus']} logical CPUs, {machine['ram_gb']} GB; "
          f"{PROVERS} proving processes", flush=True)
    report = {"kind": "load", "when": datetime.now().isoformat(timespec="seconds"), "machine": machine,
              "levels": levels, "accounts": arguments.accounts, "results": {}}
    for verifier in verifiers:
        report["results"][verifier] = run_verifier(verifier, levels, arguments.accounts)

    import json
    out_dir = ROOT / "build" / "benchmarks"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"load-{datetime.now():%Y%m%d-%H%M%S}.json"
    out.write_text(json.dumps(report, indent=1))
    print(f"\nSaved {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
