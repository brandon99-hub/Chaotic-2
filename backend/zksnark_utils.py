"""Groth16 verification through the snarkjs command line."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

VERIFICATION_KEY_PATH = Path(__file__).resolve().parents[1] / "keys" / "auth_verification_key.json"


class ZkSnarkDependencyError(RuntimeError):
    """snarkjs or the verification key is missing."""


def snarkjs_command() -> str:
    command = os.environ.get("SNARKJS_PATH") or shutil.which("snarkjs")
    if not command:
        raise ZkSnarkDependencyError("snarkjs not found; install it or set SNARKJS_PATH.")
    return command


def verify_proof(proof, public_signals, key_path: Path = VERIFICATION_KEY_PATH) -> bool:
    if not isinstance(proof, dict):
        return False
    if not Path(key_path).exists():
        raise ZkSnarkDependencyError(f"Missing {key_path}; run scripts/setup_snark.ps1.")

    with tempfile.TemporaryDirectory() as folder:
        proof_file = Path(folder, "proof.json")
        public_file = Path(folder, "public.json")
        proof_file.write_text(json.dumps(proof), encoding="utf-8")
        public_file.write_text(json.dumps(public_signals), encoding="utf-8")
        try:
            result = subprocess.run(
                [snarkjs_command(), "groth16", "verify", str(key_path), str(public_file), str(proof_file)],
                capture_output=True, text=True, timeout=60,
            )
        except subprocess.TimeoutExpired:
            return False
    return result.returncode == 0 and "OK!" in result.stdout
