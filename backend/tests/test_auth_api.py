"""
Authority API: the attack cases from the approved plan.

The zkSNARK verifier is replaced by a stand-in here, so these tests cover
everything around the proof. test_zk_proof.py covers the real circuit.
"""

import hashlib
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from Crypto.PublicKey import ECC
from fastapi.testclient import TestClient

from api_server import create_app
from database import SessionLocal
from models import Account
import oprf
from protocol import KDF_ITERATIONS, KDF_SCHEME, binding, binding_field
from sim_tpm import SimulatedTpm
from srs.ledger import TransparencyLedger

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


def blinded_point():
    """Any valid P-256 point will do here; test_oprf.py checks the real browser code."""
    return ECC.generate(curve="p256").public_key().export_key(format="SEC1", compress=True).hex()


def challenge(client, user, purpose):
    response = client.post("/api/challenge",
                           json={"user": user, "purpose": purpose, "blinded": blinded_point()})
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


# --- the password needs the authority's key (OPRF) -------------------------------

def ask(client, user, blinded, purpose="login"):
    return client.post("/api/challenge", json={"user": user, "purpose": purpose, "blinded": blinded})


def test_challenge_applies_the_users_key_to_the_blinded_password(client, user):
    from settings import load_settings
    blinded = blinded_point()
    issued = ask(client, user, blinded).json()
    assert issued["kdf"] == KDF_SCHEME
    key = oprf.user_key(load_settings().oprf_seed, user)
    assert issued["evaluated"] == oprf.blind_evaluate(key, bytes.fromhex(blinded)).hex()
    # The same every time for this user (so the password gives the same secret) ...
    assert ask(client, user, blinded).json()["evaluated"] == issued["evaluated"]
    # ... and different for every other user, so one answer does not help with another account.
    assert ask(client, "other-" + user, blinded).json()["evaluated"] != issued["evaluated"]


@pytest.mark.parametrize("blinded", [
    None, "", "zz" * 33, "02" + "ab" * 31,        # missing, not hex, too short
    "04" + "ab" * 32, "00" * 33,                  # wrong format, point at infinity
    "02" + "ff" * 32,                             # x is not a field element
])
def test_challenge_refuses_a_bad_blinded_password(client, user, blinded):
    response = ask(client, user, blinded)
    assert response.status_code in (400, 422)
    if response.status_code == 400:
        assert response.json()["error"] == "invalid_request"


def test_unknown_user_is_evaluated_like_a_known_one(client, user, tpm):
    blinded = blinded_point()
    unknown = ask(client, user, blinded).json()
    enroll(client, user, tpm)
    known = ask(client, user, blinded).json()
    assert unknown.keys() == known.keys()
    assert unknown["evaluated"] == known["evaluated"]


def _make_old_account(user):
    """As if set up before the OPRF existed."""
    db = SessionLocal()
    try:
        db.query(Account).filter(Account.user_id == user).update({"kdf": "pbkdf2"})
        db.commit()
    finally:
        db.close()


def test_accounts_from_before_the_oprf_must_set_up_again(client, user, tpm):
    enroll(client, user, tpm)
    _make_old_account(user)
    assert error_of(login(client, user, tpm)) == "set_up_again_needed"
    assert error_of(enroll(client, user, tpm)) == "set_up_again_needed"
    # "I forgot my password" sets a new password the new way; then sign-in works again.
    response = client.post("/api/reset", json=answer(challenge(client, user, "reset"), tpm))
    assert response.status_code == 200, response.text
    assert login(client, user, tpm).status_code == 200


def test_old_accounts_are_told_only_after_the_pc_has_signed(client, user, tpm):
    """A stranger's PC, or a forged quote, still just gets "denied"."""
    enroll(client, user, tpm)
    _make_old_account(user)
    assert error_of(login(client, user, SimulatedTpm())) == "denied"


def test_new_accounts_are_marked_with_the_new_scheme(client, user, tpm):
    enroll(client, user, tpm)
    db = SessionLocal()
    try:
        assert db.query(Account).filter(Account.user_id == user).one().kdf == KDF_SCHEME
    finally:
        db.close()


def test_the_oprf_seed_is_made_once_and_kept(tmp_path, monkeypatch):
    import settings
    monkeypatch.setenv("CHAOTIC_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("CHAOTIC_OPRF_SEED", raising=False)
    first = settings.load_settings().oprf_seed
    assert len(first) == 32 and (tmp_path / "oprf_seed").exists()
    assert settings.load_settings().oprf_seed == first
    monkeypatch.setenv("CHAOTIC_OPRF_SEED", "cd" * 32)
    assert settings.load_settings().oprf_seed == bytes.fromhex("cd" * 32)
    for bad in ("cd" * 31, "not hex"):
        monkeypatch.setenv("CHAOTIC_OPRF_SEED", bad)
        with pytest.raises(RuntimeError):
            settings.load_settings()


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


def release(client, user, device, by="admin@x.test"):
    return client.post("/api/devices/release", json={"user": user, "device_id": device, "by": by})


def test_changed_pcr_is_reported_and_puts_the_pc_on_hold(client, user, tpm):
    device = enroll(client, user, tpm).json()["device_id"]
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x99" * 32
    try:
        first = login(client, user, tpm)
        assert error_of(first) == "pcr_mismatch"
        detail = first.json()["detail"]
        assert detail == {"user": user, "device_id": device, "label": "Test PC",
                          "changed_pcrs": ["7"], "held": True, "alert": True}
        assert "reported" not in first.text and "99" * 32 not in first.text

        # Held: no second alert, and neither sign-in nor set-up works.
        assert error_of(login(client, user, tpm)) == "device_on_hold"
        assert error_of(enroll(client, user, tpm)) == "device_on_hold"
        tpm.pcrs[7] = original
        assert error_of(login(client, user, tpm)) == "device_on_hold"
        tpm.pcrs[7] = b"\x99" * 32

        devices = client.get(f"/api/devices?user={user}").json()["devices"]
        assert [d["status"] for d in devices] == ["held"]
        held = [d for d in client.get("/api/devices/held").json()["devices"] if d["user"] == user]
        assert [(d["device_id"], d["changed_pcrs"]) for d in held] == [(device, ["7"])]
    finally:
        tpm.pcrs[7] = original


def test_held_pc_cannot_be_revoked_by_the_user(client, user, tpm):
    device = enroll(client, user, tpm).json()["device_id"]
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x99" * 32
    try:
        login(client, user, tpm)
        response = client.post("/api/devices/revoke", json={"user": user, "device_id": device})
        assert response.status_code == 409 and response.json()["error"] == "device_on_hold"
    finally:
        tpm.pcrs[7] = original


def test_release_allows_set_up_again_with_the_password(client, user, tpm):
    device = enroll(client, user, tpm).json()["device_id"]
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x55" * 32
    try:
        assert error_of(login(client, user, tpm)) == "pcr_mismatch"
        assert release(client, user, "0" * 64).status_code == 404
        assert release(client, user, device).status_code == 200
        assert release(client, user, device).status_code == 404          # once

        # Released: a sign-in still fails, but does not hold or alert again.
        again = login(client, user, tpm)
        assert error_of(again) == "pcr_mismatch"
        assert again.json()["detail"]["held"] is False and again.json()["detail"]["alert"] is False

        assert error_of(enroll(client, user, tpm, password=WRONG_PASSWORD)) == "denied"
        set_up = enroll(client, user, tpm)
        assert set_up.status_code == 200
        assert set_up.json()["baseline_changed"] == ["7"]
        assert login(client, user, tpm).status_code == 200
        assert [d["status"] for d in client.get(f"/api/devices?user={user}").json()["devices"]] == ["active"]
    finally:
        tpm.pcrs[7] = original


def test_released_pc_back_in_its_old_state_signs_in(client, user, tpm):
    device = enroll(client, user, tpm).json()["device_id"]
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x55" * 32
    login(client, user, tpm)
    tpm.pcrs[7] = original
    release(client, user, device)
    assert login(client, user, tpm).status_code == 200
    assert client.get(f"/api/devices?user={user}").json()["devices"][0]["status"] == "active"


def test_setting_up_an_unchanged_pc_again_reports_no_change(client, user, tpm):
    enroll(client, user, tpm)
    assert enroll(client, user, tpm).json()["baseline_changed"] == []
    assert "baseline_changed" not in enroll(client, user + "x", tpm).json()


def test_reset_from_another_pc_revokes_a_held_one(client, user, tpm):
    enroll(client, user, tpm)
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x55" * 32
    try:
        login(client, user, tpm)
    finally:
        tpm.pcrs[7] = original
    body = answer(challenge(client, user, "reset"), SimulatedTpm(), password="3333")
    assert client.post("/api/reset", json=body).status_code == 200
    assert [d["status"] for d in client.get(f"/api/devices?user={user}").json()["devices"]] == [
        "revoked", "active"]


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
    codes = [client.post("/api/challenge", json={"user": user, "purpose": "login",
                                                 "blinded": blinded_point()}).status_code
             for _ in range(40)]
    assert 429 in codes


def test_one_caller_cannot_use_up_anothers_allowance(client, user):
    def ask(address):
        return client.post("/api/challenge",
                           json={"user": user, "purpose": "login", "client": address,
                                 "blinded": blinded_point()}).status_code

    assert 429 in [ask("203.0.113.9") for _ in range(25)]       # the nuisance
    assert ask("198.51.100.4") == 200                           # the account's owner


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
    state = client.get("/api/audit/verify").json()
    assert state["integrity_valid"] is True
    assert state["entries"] >= 1 and len(state["last_hash"]) == 64


def test_ledger_records_which_pcrs_changed_and_who_released(client, user, tpm):
    from settings import load_settings
    device = enroll(client, user, tpm).json()["device_id"]
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x55" * 32
    try:
        login(client, user, tpm)
    finally:
        tpm.pcrs[7] = original
    release(client, user, device, by="it@x.test")
    path = load_settings().data_dir / "transparency_ledger.jsonl"
    mine = [json.loads(line) for line in path.read_text().splitlines() if user in line]
    text = json.dumps(mine[-2:])
    assert '"changed_pcrs": ["7"]' in text and '"released_by": "it@x.test"' in text
    assert client.get("/api/audit/verify").json()["integrity_valid"] is True


def filled_ledger(path, lines=4):
    ledger = TransparencyLedger(str(path))
    for number in range(lines):
        ledger.append_entry("login", {"number": number})
    return ledger


@pytest.mark.parametrize("tamper", [
    lambda lines: lines[:1] + lines[2:],                        # a line removed
    lambda lines: lines[1:],                                    # the first removed
    lambda lines: [lines[0], lines[2], lines[1], lines[3]],     # reordered
    lambda lines: lines[:2] + [lines[2].replace('"number": 2', '"number": 9')] + lines[3:],
    lambda lines: lines[:2] + ["not json"] + lines[2:],
])
def test_ledger_notices_tampering(tmp_path, tamper):
    ledger = filled_ledger(tmp_path / "ledger.jsonl")
    assert ledger.verify_ledger_integrity()
    lines = ledger.ledger_path.read_text().splitlines()
    ledger.ledger_path.write_text("\n".join(tamper(lines)) + "\n")
    assert not ledger.verify_ledger_integrity()


def test_ledger_chain_continues_after_a_restart(tmp_path):
    filled_ledger(tmp_path / "ledger.jsonl")
    state = filled_ledger(tmp_path / "ledger.jsonl").check()
    assert state["valid"] and state["entries"] == 8


def test_ledger_stays_chained_under_parallel_writes(tmp_path):
    ledger = TransparencyLedger(str(tmp_path / "ledger.jsonl"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda n: ledger.append_entry("login", {"number": n}), range(200)))
    assert ledger.check()["valid"] and ledger.check()["entries"] == 200


def test_ledger_accepts_lines_written_before_chaining_only_at_the_start(tmp_path):
    path = tmp_path / "ledger.jsonl"
    old = {"timestamp": 1, "event_type": "login", "data": {}}
    old["entry_hash"] = hashlib.sha256(json.dumps(old, sort_keys=True).encode()).hexdigest()
    path.write_text(json.dumps(old) + "\n")
    ledger = filled_ledger(path, lines=2)
    assert ledger.verify_ledger_integrity()
    path.write_text(path.read_text() + json.dumps(old) + "\n")
    assert not ledger.verify_ledger_integrity()


@pytest.mark.parametrize("variable, value", [
    ("CHAOTIC_API_KEY", ""), ("CHAOTIC_API_KEY", "short"),
    ("CHAOTIC_SITE_ORIGIN", ""), ("CHAOTIC_SITE_ORIGIN", "http://public.example.test"),
])
def test_server_refuses_to_start_with_unsafe_settings(monkeypatch, variable, value):
    monkeypatch.setenv(variable, value)
    with pytest.raises(RuntimeError):
        create_app(proof_verifier=fake_verifier)


def test_an_existing_database_gets_the_new_column(tmp_path, monkeypatch):
    """Accounts already there are marked as made the old way; running it twice is harmless."""
    from sqlalchemy import create_engine, text
    import db_store
    old = create_engine(f"sqlite:///{(tmp_path / 'old.db').as_posix()}")
    with old.begin() as connection:
        connection.execute(text("CREATE TABLE accounts (id INTEGER PRIMARY KEY, user_id VARCHAR, "
                                "salt VARCHAR, commitment TEXT)"))
        connection.execute(text("INSERT INTO accounts (user_id, salt, commitment) "
                                "VALUES ('a@b.test', '00', '1')"))
    monkeypatch.setattr(db_store, "engine", old)
    db_store.add_missing_columns()
    db_store.add_missing_columns()
    with old.connect() as connection:
        assert connection.execute(text("SELECT kdf FROM accounts")).scalar() == "pbkdf2"



# --- PIN keys (agent 2.0) -------------------------------------------------------

@pytest.mark.parametrize("kwargs", [{"attributes": 0x00050472}, {"policy": bytes(range(1, 33))}])
def test_setup_needs_a_key_that_needs_a_pin(client, user, kwargs):
    old_agent = SimulatedTpm(**kwargs)
    assert error_of(enroll(client, user, old_agent)) == "agent_update_needed"
    assert client.get("/api/devices", params={"user": user}).json()["devices"] == []


def test_a_pc_with_an_old_key_must_set_up_again(client, user):
    """Enrolled before agent 2.0 (written directly, as the old version did)."""
    import db_store
    from quote_verifier import device_id
    old_agent = SimulatedTpm(0x00050472)
    pcrs = {str(i): value.hex() for i, value in old_agent.pcrs.items()}
    db_store.save_enrollment(user, "00" * 16, PASSWORD, device_id(old_agent.public_area), "Old",
                             old_agent.public_area.hex(), pcrs, kdf=KDF_SCHEME)
    assert error_of(login(client, user, old_agent)) == "set_up_again_needed"
