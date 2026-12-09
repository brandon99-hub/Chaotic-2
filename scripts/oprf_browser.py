"""
What the sign-in page does with the password, for tests and scripts/benchmark.py.

Mirrors deriveSecret() in chaotic_erpnext/public/js/chaotic.js: blind the
password (RFC 9497 OPRF, P256-SHA256), let the authority apply the user's key,
remove the blind, then PBKDF2 over the result. The OPRF steps run in node with
the same library the page uses (scripts/oprf/client.mjs, needs `npm ci`).
"""

import hashlib
import json
import subprocess
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "scripts" / "oprf" / "client.mjs"
SNARK_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def _node(request):
    done = subprocess.run(["node", str(CLIENT)], input=json.dumps(request), capture_output=True,
                          text=True, cwd=ROOT, timeout=60, check=True)
    return json.loads(done.stdout)


def _password(password: str) -> str:
    return unicodedata.normalize("NFKC", password).encode().hex()


def blind(password: str) -> dict:
    """{"blind": hex (keep), "blinded": hex (send with the challenge request)}."""
    return _node({"blind": _password(password)})


def unblind(password: str, blinded: dict, evaluated: str) -> bytes:
    """The OPRF output: 32 bytes."""
    output = _node({"finalize": _password(password), "blind": blinded["blind"], "evaluated": evaluated})
    return bytes.fromhex(output["output"])


def stretch(output: bytes, salt: str, iterations: int) -> int:
    """PBKDF2 over the OPRF output: the secret X the proof is about."""
    key = hashlib.pbkdf2_hmac("sha256", output, bytes.fromhex(salt), iterations, 32)
    return int.from_bytes(key, "big") % SNARK_FIELD


def derive(password: str, blinded: dict, issued: dict) -> int:
    return stretch(unblind(password, blinded, issued["evaluated"]), issued["salt"],
                   issued["kdf_iterations"])
