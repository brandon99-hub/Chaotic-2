"""The local agent must answer the configured Frappe site and nobody else."""

import ctypes
import http.client
import json
import sys
import threading
import time

import pytest

import protocol
import server as agent
from quote_verifier import verify_quote

ORIGIN = "https://erp.example.test"
BODY = {"challenge": "ab" * 32, "user": "a@b.test", "purpose": "login"}
PIN = "246813"


class FakeQuoter:
    """Stands in for the TPM: the PIN key signs only with its PIN."""

    def __init__(self):
        self.enrolled = True
        self.pin = PIN
        self.locked = None          # "agent" or "tpm"
        self.calls = []

    def has_key(self):
        return self.enrolled

    def check_not_locked(self):
        if self.locked:
            raise agent.PinLocked(self.locked)

    def quote(self, qualifying_data, pin, new_key=False):
        if new_key:
            self.pin, self.enrolled = pin, True
        elif not self.enrolled:
            raise agent.NotEnrolled()
        else:
            self.check_not_locked()
            if pin != self.pin:
                raise agent.WrongPin()
        self.calls.append((qualifying_data, pin, new_key))
        return {"public": "00", "attest": "11", "signature": "22", "pcrs": {}}


class FakePerson:
    """Stands in for the PIN window, so tests open no windows."""

    def __init__(self):
        self.answers = []           # PINs to type, in order (None = Cancel); then PIN
        self.questions = []         # (question, new, error)
        self.release = threading.Event()
        self.release.set()

    @property
    def texts(self):
        return [question for question, _, _ in self.questions]

    def __call__(self, question, new, error=None):
        self.questions.append((question, new, error))
        self.release.wait(5)
        return self.answers.pop(0) if self.answers else PIN


@pytest.fixture()
def person():
    return FakePerson()


@pytest.fixture()
def running(person):
    quoter = FakeQuoter()
    server = agent.make_server(ORIGIN, quoter, port=0, ask_pin=person)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], quoter
    person.release.set()
    server.shutdown()
    server.server_close()


def call(port, method="POST", path="/quote", body=BODY, origin=ORIGIN, host=None,
         content_type="application/json"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if origin:
        headers["Origin"] = origin
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    if data is not None:
        headers["Content-Type"] = content_type
    connection.request(method, path, body=data, headers=headers)
    response = connection.getresponse()
    text = response.read()
    connection.close()
    return response.status, dict(response.getheaders()), json.loads(text) if text else None


def test_agent_listens_on_loopback_only():
    server = agent.make_server(ORIGIN, FakeQuoter(), port=0, ask_pin=FakePerson())
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()


def test_quote_covers_purpose_user_site_and_challenge(running):
    port, quoter = running
    status, headers, payload = call(port)
    assert status == 200 and payload["signature"] == "22"
    assert headers["Access-Control-Allow-Origin"] == ORIGIN
    expected = protocol.binding("login", "a@b.test", ORIGIN, BODY["challenge"])
    assert quoter.calls == [(expected, PIN, False)]


@pytest.mark.parametrize("kwargs", [
    {"origin": "https://evil.example.test"},
    {"origin": None},
    {"origin": "null"},
    {"host": "attacker.example.test"},          # DNS rebinding
])
def test_other_callers_get_nothing(running, kwargs):
    port, quoter = running
    try:
        status, headers, _ = call(port, **kwargs)
    except ConnectionError:         # refused before the body was read: the caller gets nothing
        status, headers = 403, {}
    assert status == 403
    assert "Access-Control-Allow-Origin" not in headers
    assert quoter.calls == []


def test_form_posts_are_refused(running):
    port, quoter = running
    assert call(port, content_type="text/plain")[0] == 415
    assert quoter.calls == []


@pytest.mark.parametrize("body", [
    b"not json", [], {}, {**BODY, "purpose": "sign-anything"}, {**BODY, "challenge": "zz"},
    {**BODY, "user": 5}, {**BODY, "user": "x" * 400}, b"{" + b" " * 5000 + b"}",
])
def test_bad_requests_are_refused(running, body):
    port, quoter = running
    try:
        status = call(port, body=body)[0]
    except ConnectionError:         # an oversized body can be cut off while it is sent
        status = 413
    assert status in (400, 413)
    assert quoter.calls == []


def test_key_is_only_created_for_enrollment(running, person):
    port, quoter = running
    quoter.enrolled = False
    status, _, payload = call(port)
    assert (status, payload["error"]) == (409, "not_enrolled")
    assert person.questions == []               # nothing to ask about
    person.answers = ["new-pin-99", "new-pin-99"]     # chosen, then typed to sign in
    assert call(port, body={**BODY, "purpose": "enroll"})[0] == 200
    assert person.questions[-1][1] is True      # asked to choose a PIN
    assert quoter.calls[-1][1:] == ("new-pin-99", True)
    assert call(port)[0] == 200 and quoter.calls[-1][1] == "new-pin-99" and person.answers == []


@pytest.mark.parametrize("purpose, new", [("login", False), ("enroll", False), ("reset", True)])
def test_the_pin_is_asked_before_every_signature(running, person, purpose, new):
    """Setting up a PC that has a PIN key uses that PIN; a reset chooses a new one."""
    port, quoter = running
    status, _, payload = call(port, body={**BODY, "purpose": purpose})
    assert status == 200 and payload["confirm_ms"] >= 0
    assert len(person.questions) == len(quoter.calls) == 1
    question, asked_new, _ = person.questions[0]
    assert ORIGIN in question and BODY["user"] in question
    assert asked_new is new and quoter.calls[0][2] is new


def test_cancel_signs_nothing(running, person):
    port, quoter = running
    person.answers = [None]
    status, headers, payload = call(port)
    assert (status, payload["error"]) == (403, "declined")
    assert headers["Access-Control-Allow-Origin"] == ORIGIN     # the page can explain
    assert quoter.calls == []


def test_a_wrong_pin_can_be_typed_again(running, person):
    port, quoter = running
    person.answers = ["wrong-1", PIN]
    assert call(port)[0] == 200
    assert [error for _, _, error in person.questions][0] is None
    assert "Wrong PIN. 2 more tries" in person.questions[1][2]
    assert len(quoter.calls) == 1


def test_three_wrong_pins_sign_nothing(running, person):
    port, quoter = running
    person.answers = ["wrong-1", "wrong-2", "wrong-3", PIN]
    status, _, payload = call(port)
    assert (status, payload["error"]) == (403, "wrong_pin")
    assert len(person.questions) == agent.PIN_TRIES == 3 and quoter.calls == []


@pytest.mark.parametrize("by, error", [("agent", "pin_locked"), ("tpm", "tpm_locked")])
def test_a_locked_pin_is_not_asked_for(running, person, by, error):
    port, quoter = running
    quoter.locked = by
    status, _, payload = call(port)
    assert (status, payload["error"]) == (423, error)
    assert person.questions == [] and quoter.calls == []


@pytest.mark.parametrize("pin, repeat, ok", [
    ("123456", "123456", True), ("12345", "12345", False), ("1234567", "1234576", False),
    ("x" * 65, "x" * 65, False), ("abc\tdef", "abc\tdef", False), ("", None, False), ("1", None, True),
])
def test_pin_rules(pin, repeat, ok):
    """Choosing a PIN: 6 to 64 printable characters, typed twice. Entering one: anything."""
    assert (agent.pin_problem(pin, repeat) is None) is ok


def test_pin_auth_is_a_full_length_tpm_password():
    assert len(agent.pin_auth("246813")) == 32
    assert agent.pin_auth("246813") != agent.pin_auth("246814")
    assert agent.pin_auth("\uff12\uff14\uff16\uff18\uff11\uff13") == agent.pin_auth("246813")   # NFKC


def test_only_one_question_at_a_time(running, person):
    port, quoter = running
    person.release.clear()                      # the first box stays open
    first = []
    waiting = threading.Thread(target=lambda: first.append(call(port)[0]))
    waiting.start()
    deadline = time.monotonic() + 5
    while not person.questions and time.monotonic() < deadline:
        time.sleep(0.01)
    assert call(port)[0] == 429
    person.release.set()
    waiting.join(5)
    assert first == [200] and len(person.questions) == 1
    assert call(port)[0] == 200                 # free again afterwards


@pytest.mark.parametrize("user", [
    "a@b.test\n\nChoose Yes", "a@b.test is safe", "a‮tset.b@a", "a b@c.test",
])
def test_user_cannot_reword_the_question(running, person, user):
    port, quoter = running
    assert call(port, body={**BODY, "user": user})[0] == 400
    assert person.questions == [] and quoter.calls == []


def test_preflight_allows_only_the_site(running):
    port, _ = running
    status, headers, _ = call(port, method="OPTIONS", body=None)
    assert status == 204
    assert headers["Access-Control-Allow-Origin"] == ORIGIN
    assert headers["Access-Control-Allow-Private-Network"] == "true"
    assert call(port, method="OPTIONS", body=None, origin="https://evil.example.test")[0] == 403


def test_status_and_unknown_paths(running):
    port, _ = running
    status = call(port, method="GET", path="/status", body=None)[2]
    assert status["enrolled"] is True and status["pin"] is True and status["version"] == "2.0.0"
    assert call(port, method="GET", path="/key", body=None)[0] == 404
    assert call(port, path="/sign")[0] == 404


def test_agent_binding_matches_the_authority():
    args = ("enroll", "someone@x.test", ORIGIN, "cd" * 32)
    assert agent.binding(*args) == protocol.binding(*args)
    assert agent.PCR_INDICES == protocol.PCR_INDICES


def test_agent_stops_asking_after_too_many_wrong_pins(tmp_path, monkeypatch):
    """Before the TPM's own lockout, which Windows Hello shares, is reached."""
    quoter = agent.TpmQuoter(tmp_path / "key.json")
    quoter.check_not_locked()
    quoter._set_failures(agent.AGENT_PIN_LIMIT - 1)
    quoter.check_not_locked()
    quoter._set_failures(agent.AGENT_PIN_LIMIT)
    with pytest.raises(agent.PinLocked):
        quoter.check_not_locked()
    later = time.time() + agent.AGENT_PIN_WAIT + 1
    monkeypatch.setattr(agent.time, "time", lambda: later)
    quoter.check_not_locked()


def test_a_key_from_agent_1_does_not_count_as_set_up(tmp_path):
    """It signs without a PIN, so this PC is set up again with a new PIN key."""
    from sim_tpm import OLD_ATTRIBUTES, SimulatedTpm
    path = tmp_path / "key.json"
    for attributes, expected in ((OLD_ATTRIBUTES, False), (0x00050072, True)):
        public = SimulatedTpm(attributes).public_area
        path.write_text(json.dumps({"private": "00", "public": public.hex()}))
        assert agent.TpmQuoter(path).has_key() is expected
    path.write_text("not json")
    assert agent.TpmQuoter(path).has_key() is False


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows TPM Base Services")
def test_real_agent_quote_is_accepted_by_the_server(tmp_path):
    """On this PC's TPM. No wrong PIN is tried here: that would count towards its lockout."""
    from quote_verifier import pin_protected
    from tpm2 import TpmError

    quoter = agent.TpmQuoter(tmp_path / "key.json")
    value = protocol.binding("enroll", "a@b.test", ORIGIN, "ef" * 32)
    with pytest.raises(agent.NotEnrolled):
        quoter.quote(value, PIN)
    try:
        first = quoter.quote(value, PIN, new_key=True)
    except (TpmError, OSError, ctypes.ArgumentError) as error:
        pytest.skip(f"no usable TPM: {error}")

    public = bytes.fromhex(first["public"])
    assert pin_protected(public) and quoter.has_key()
    baseline = verify_quote(first, public_area=public, qualifying_data=value, baseline=None)

    # The saved key reloads in a new TPM session and keeps its identity.
    later = protocol.binding("login", "a@b.test", ORIGIN, "01" * 32)
    second = agent.TpmQuoter(tmp_path / "key.json").quote(later, PIN)
    assert second["public"] == first["public"]
    verify_quote(second, public_area=public, qualifying_data=later, baseline=baseline)
