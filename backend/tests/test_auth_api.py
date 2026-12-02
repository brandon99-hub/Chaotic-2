"""
Authority API: the attack cases from the approved plan.

The zkSNARK verifier is replaced by a stand-in here, so these tests cover
everything around the proof. test_zk_proof.py covers the real circuit.
"""

import os
import uuid

import pytest
from fastapi.testclient import TestClient

from api_server import create_app
from database import SessionLocal
from models import Account
from protocol import KDF_ITERATIONS, binding, binding_field
from sim_tpm import SimulatedTpm

KEY = {"X-Chaotic-Key": os.environ["CHAOTIC_API_KEY"]}
ORIGIN = os.environ["CHAOTIC_SITE_ORIGIN"]
PASSWORD = "1111"          # stands for the commitment of the right password
WRONG_PASSWORD = "2222"


def fake_verifier(proof, public_signals):
    return proof == {"valid_for": public_signals}


@pytest.fixture(scope="module")
def client():
    return TestClient(create_app(proof_verifier=fake_verifier), headers=KEY)


@pytest.fixture
def user():
    return f"{uuid.uuid4().hex}@example.test"


@pytest.fixture(scope="module")
def tpm():
    return SimulatedTpm()


def challenge(client, user, purpose):
    response = client.post("/api/challenge", json={"user": user, "purpose": purpose})
    assert response.status_code == 200, response.text
    return response.json()


def answer(issued, tpm, password=PASSWORD, origin=ORIGIN, **overrides):
    """What an honest browser plus agent would send for a challenge."""
    value = binding(issued["purpose"], issued["user"], origin, issued["challenge"])
    signals = [password, binding_field(value)]
    body = {
        "challenge_id": issued["challenge_id"],
        "proof": {"valid_for": signals},
        "public_signals": signals,
        "quote": tpm.quote(value),
        "label": "Test PC",
    }
    body.update(overrides)
    return body


def enroll(client, user, tpm, password=PASSWORD):
    return client.post("/api/enroll", json=answer(challenge(client, user, "enroll"), tpm, password))


def login(client, user, tpm, **kwargs):
    return client.post("/api/login", json=answer(challenge(client, user, "login"), tpm, **kwargs))


def error_of(response):
    assert response.status_code >= 400, response.text
    return response.json()["error"]


# --- access control ----------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/health", "/api/devices?user=a@b.test", "/metrics"])
@pytest.mark.parametrize("headers", [{}, {"X-Chaotic-Key": "wrong"}])
def test_every_route_needs_the_api_key(path, headers):
    anonymous = TestClient(create_app(proof_verifier=fake_verifier))
    assert anonymous.get(path, headers=headers).status_code == 401


@pytest.mark.parametrize("path", ["/docs", "/openapi.json", "/redoc"])
def test_api_documentation_is_disabled(client, path):
    assert client.get(path).status_code == 404


@pytest.mark.parametrize("path", [
    "/api/devices/attest", "/api/devices/enroll", "/api/devices/rename", "/api/register",
    "/api/register/g0", "/api/auth/verify", "/api/auth/initiate_remote",
])
def test_old_bypass_routes_are_gone(client, path):
    assert client.post(path, json={}).status_code in (404, 405)


# --- enrollment and login ----------------------------------------------------

def test_enroll_then_login(client, user, tpm):
    assert enroll(client, user, tpm).status_code == 200
    response = login(client, user, tpm)
    assert response.status_code == 200
    assert response.json()["user"] == user


def test_challenge_describes_the_key_derivation(client, user, tpm):
    first = challenge(client, user, "enroll")
    assert first["kdf_iterations"] == KDF_ITERATIONS
    assert first["registered"] is False
    assert len(bytes.fromhex(first["salt"])) == 16
    enroll(client, user, tpm)
    assert challenge(client, user, "enroll")["registered"] is True


def test_unknown_user_looks_like_a_known_one(client, user):
    first, second = challenge(client, user, "login"), challenge(client, user, "login")
    assert first["salt"] == second["salt"]
    assert "registered" not in first
    assert first["challenge"] != second["challenge"]


def test_commitment_is_never_returned(client, user, tpm):
    enroll(client, user, tpm, password="987654321987654321")
    seen = str(challenge(client, user, "login")) + client.get(f"/api/devices?user={user}").text
    assert "987654321987654321" not in seen


def test_wrong_password_is_denied(client, user, tpm):
    enroll(client, user, tpm)
    assert error_of(login(client, user, tpm, password=WRONG_PASSWORD)) == "denied"


def test_mock_proof_is_denied(client, user, tpm):
    enroll(client, user, tpm)
    assert error_of(login(client, user, tpm, proof={"machine_verified": True})) == "denied"


def test_challenge_cannot_be_replayed(client, user, tpm):
    enroll(client, user, tpm)
    body = answer(challenge(client, user, "login"), tpm)
    assert client.post("/api/login", json=body).status_code == 200
    assert error_of(client.post("/api/login", json=body)) == "challenge_expired"


def test_answer_to_another_challenge_is_denied(client, user, tpm):
    enroll(client, user, tpm)
    old = answer(challenge(client, user, "login"), tpm)
    old["challenge_id"] = challenge(client, user, "login")["challenge_id"]
    assert error_of(client.post("/api/login", json=old)) == "denied"


def test_login_challenge_cannot_enroll(client, user, tpm):
    body = answer(challenge(client, user, "login"), tpm)
    assert error_of(client.post("/api/enroll", json=body)) == "challenge_expired"


def test_quote_made_for_another_site_is_denied(client, user, tpm):
    enroll(client, user, tpm)
    assert error_of(login(client, user, tpm, origin="https://evil.example.test")) == "denied"


def test_unknown_device_is_denied(client, user, tpm):
    enroll(client, user, tpm)
    assert error_of(login(client, user, SimulatedTpm())) == "denied"


def test_changed_pcr_is_reported_and_denied(client, user, tpm):
    enroll(client, user, tpm)
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x99" * 32
    try:
        assert error_of(login(client, user, tpm)) == "pcr_mismatch"
    finally:
        tpm.pcrs[7] = original


def test_rebaseline_needs_the_password(client, user, tpm):
    enroll(client, user, tpm)
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x55" * 32
    try:
        assert error_of(enroll(client, user, tpm, password=WRONG_PASSWORD)) == "denied"
        assert error_of(login(client, user, tpm)) == "pcr_mismatch"
        assert enroll(client, user, tpm).status_code == 200
        assert login(client, user, tpm).status_code == 200
    finally:
        tpm.pcrs[7] = original


def test_second_device_needs_the_password(client, user, tpm):
    enroll(client, user, tpm)
    other = SimulatedTpm()
    assert error_of(enroll(client, user, other, password=WRONG_PASSWORD)) == "denied"
    assert error_of(login(client, user, other)) == "denied"
    assert enroll(client, user, other).status_code == 200
    assert login(client, user, other).status_code == 200


def test_revoked_device_is_denied(client, user, tpm):
    device = enroll(client, user, tpm).json()["device_id"]
    assert client.post("/api/devices/revoke", json={"user": user, "device_id": device}).status_code == 200
    assert error_of(login(client, user, tpm)) == "denied"


def test_cannot_revoke_another_users_device(client, user, tpm):
    device = enroll(client, user, tpm).json()["device_id"]
    response = client.post("/api/devices/revoke", json={"user": "someone@else.test", "device_id": device})
    assert response.status_code == 404
    assert login(client, user, tpm).status_code == 200


def test_reset_replaces_password_and_revokes_devices(client, user, tpm):
    enroll(client, user, tpm)
    old_salt = challenge(client, user, "login")["salt"]
    new_pc = SimulatedTpm()
    body = answer(challenge(client, user, "reset"), new_pc, password="3333")
    assert client.post("/api/reset", json=body).status_code == 200

    assert challenge(client, user, "login")["salt"] != old_salt
    assert error_of(login(client, user, tpm, password="3333")) == "denied"      # revoked PC
    assert error_of(login(client, user, new_pc)) == "denied"                    # old password
    assert login(client, user, new_pc, password="3333").status_code == 200


def test_reset_of_unregistered_user_is_denied(client, user, tpm):
    body = answer(challenge(client, user, "reset"), tpm)
    assert error_of(client.post("/api/reset", json=body)) == "denied"


def test_commitment_outside_the_field_is_refused(client, user, tpm):
    huge = str(2**255)
    assert error_of(enroll(client, user, tpm, password=huge)) == "denied"
    db = SessionLocal()
    try:
        assert db.query(Account).filter(Account.user_id == user).first() is None
    finally:
        db.close()


def test_challenges_are_rate_limited_per_user(client, user):
    codes = [client.post("/api/challenge", json={"user": user, "purpose": "login"}).status_code
             for _ in range(40)]
    assert 429 in codes


# --- reporting ---------------------------------------------------------------

def test_benchmarks_report_only_measurements(client, user, tpm):
    enroll(client, user, tpm)
    login(client, user, tpm)
    stats = client.get("/api/benchmarks").json()["stats"]
    assert stats["successful_logins"] >= 1
    assert stats["average_login_ms"] > 0
    assert "security_score" not in stats and "pass_fail_matrix" not in stats


def test_audit_ledger_verifies(client, user, tpm):
    enroll(client, user, tpm)
    assert client.get("/api/audit/verify").json()["integrity_valid"] is True


@pytest.mark.parametrize("variable, value", [
    ("CHAOTIC_API_KEY", ""), ("CHAOTIC_API_KEY", "short"),
    ("CHAOTIC_SITE_ORIGIN", ""), ("CHAOTIC_SITE_ORIGIN", "http://public.example.test"),
])
def test_server_refuses_to_start_with_unsafe_settings(monkeypatch, variable, value):
    monkeypatch.setenv(variable, value)
    with pytest.raises(RuntimeError):
        create_app(proof_verifier=fake_verifier)
