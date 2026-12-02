"""
The real circuit and verification key. Skipped until scripts/setup_snark.ps1
has produced the artifacts.
"""

import hashlib
import json
import os
import subprocess
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import zksnark_utils
from protocol import KDF_ITERATIONS, SNARK_FIELD, binding, binding_field
from sim_tpm import SimulatedTpm

ROOT = Path(__file__).resolve().parents[2]
WASM = ROOT / "build" / "auth_js" / "auth.wasm"
ZKEY = ROOT / "keys" / "auth_proving_key.zkey"


def circuit_is_current():
    """True once the keys match this circuit: two public signals, one output."""
    if not (WASM.exists() and ZKEY.exists() and zksnark_utils.VERIFICATION_KEY_PATH.exists()):
        return False
    symbols = ROOT / "build" / "auth.sym"
    return symbols.exists() and "main.commitment" in symbols.read_text()


pytestmark = pytest.mark.skipif(not circuit_is_current(), reason="run scripts/setup_snark.ps1 first")


def derive(password: str, salt: str) -> int:
    """What the browser does with WebCrypto."""
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), KDF_ITERATIONS, 32)
    return int.from_bytes(key, "big") % SNARK_FIELD


def prove(secret: int, challenge: str, folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "input.json").write_text(json.dumps({"X": str(secret), "challenge": challenge}))
    subprocess.run(
        [zksnark_utils.snarkjs_command(), "groth16", "fullprove", str(folder / "input.json"),
         str(WASM), str(ZKEY), str(folder / "proof.json"), str(folder / "public.json")],
        check=True, capture_output=True, timeout=120,
    )
    return (json.loads((folder / "proof.json").read_text()),
            json.loads((folder / "public.json").read_text()))


def test_proof_verifies_and_is_bound_to_its_public_signals(tmp_path):
    proof, signals = prove(12345, "67890", tmp_path)
    assert len(signals) == 2 and signals[1] == "67890"
    assert zksnark_utils.verify_proof(proof, signals)
    assert not zksnark_utils.verify_proof(proof, [signals[0], "67891"])
    assert not zksnark_utils.verify_proof(proof, [str(int(signals[0]) + 1), signals[1]])
    assert not zksnark_utils.verify_proof({"machine_verified": True}, signals)


def test_commitment_depends_only_on_the_secret(tmp_path):
    first = prove(111, "1", tmp_path / "a")[1][0]
    assert prove(111, "2", tmp_path / "b")[1][0] == first
    assert prove(112, "1", tmp_path / "c")[1][0] != first
    assert first != "111"


def test_public_values_do_not_reveal_the_secret(tmp_path):
    """The old circuit allowed X = commitment / public value."""
    secret = 424242
    signals = prove(secret, "999983", tmp_path)[1]
    commitment, challenge = int(signals[0]), int(signals[1])
    assert secret not in (commitment, commitment * pow(challenge, -1, SNARK_FIELD) % SNARK_FIELD)


def test_enroll_and_login_with_real_proofs(tmp_path):
    from api_server import create_app

    client = TestClient(create_app(), headers={"X-Chaotic-Key": os.environ["CHAOTIC_API_KEY"]})
    user, tpm = f"{uuid.uuid4().hex}@example.test", SimulatedTpm()

    def attempt(purpose, password, folder):
        issued = client.post("/api/challenge", json={"user": user, "purpose": purpose}).json()
        value = binding(purpose, user, os.environ["CHAOTIC_SITE_ORIGIN"], issued["challenge"])
        assert binding_field(value) == issued["binding_field"]
        proof, signals = prove(derive(password, issued["salt"]), issued["binding_field"],
                               tmp_path / folder)
        return client.post(f"/api/{purpose}", json={
            "challenge_id": issued["challenge_id"], "proof": proof,
            "public_signals": signals, "quote": tpm.quote(value), "label": "Test PC",
        })

    assert attempt("enroll", "correct horse battery", "enroll").status_code == 200
    assert attempt("login", "correct horse battery", "good").status_code == 200
    assert attempt("login", "wrong password", "bad").status_code == 401
