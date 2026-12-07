"""Proving and a long-running verifier for the benchmark scripts.

Proofs are made with the snarkjs command line (the browser uses the same
library compiled to run in the page, so its times are measured separately).
"""

import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WASM = ROOT / "build" / "auth_js" / "auth.wasm"
ZKEY = ROOT / "keys" / "auth_proving_key.zkey"
VERIFICATION_KEY = ROOT / "keys" / "auth_verification_key.json"
WORKER = Path(__file__).resolve().parent / "verify_worker.js"


def _snarkjs():
    sys.path.insert(0, str(ROOT / "backend"))
    import zksnark_utils
    return zksnark_utils.snarkjs_command()


def prove(secret, challenge_field):
    """Return (proof, public_signals) for secret X and the challenge field."""
    folder = Path(tempfile.mkdtemp(prefix="chaotic-prove-"))
    try:
        (folder / "input.json").write_text(json.dumps({"X": str(secret), "challenge": str(challenge_field)}))
        subprocess.run(
            [_snarkjs(), "groth16", "fullprove", str(folder / "input.json"), str(WASM), str(ZKEY),
             str(folder / "proof.json"), str(folder / "public.json")],
            check=True, capture_output=True, timeout=300,
        )
        return (json.loads((folder / "proof.json").read_text()),
                json.loads((folder / "public.json").read_text()))
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _global_node_modules():
    npm = "npm.cmd" if sys.platform == "win32" else "npm"
    return subprocess.run([npm, "root", "-g"], capture_output=True, text=True, timeout=60).stdout.strip()


class PersistentVerifier:
    """A pool of long-running Node processes that verify Groth16 proofs.

    Call it like zksnark_utils.verify_proof. Each call borrows one process, so
    `workers` calls can run at the same time.
    """

    def __init__(self, workers=1):
        environment = {**os.environ, "NODE_PATH": _global_node_modules()}
        self._idle = queue.Queue()
        self._all = []
        for _ in range(workers):
            process = subprocess.Popen(
                ["node", str(WORKER), str(VERIFICATION_KEY)], env=environment,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
            if process.stdout.readline().strip() != "ready":
                raise RuntimeError("verify_worker.js did not start")
            self._all.append(process)
            self._idle.put(process)

    def __call__(self, proof, public_signals):
        if not isinstance(proof, dict):
            return False
        process = self._idle.get()
        try:
            process.stdin.write(json.dumps({"proof": proof, "publicSignals": public_signals}) + "\n")
            process.stdin.flush()
            return process.stdout.readline().strip() == "1"
        finally:
            self._idle.put(process)

    def close(self):
        for process in self._all:
            try:
                process.stdin.close()
                process.wait(timeout=10)
            except (OSError, subprocess.SubprocessError):
                process.kill()
