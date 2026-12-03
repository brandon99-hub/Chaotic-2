"""The local agent must answer the configured Frappe site and nobody else."""

import ctypes
import http.client
import json
import sys
import threading

import pytest

import protocol
import server as agent
from quote_verifier import verify_quote

ORIGIN = "https://erp.example.test"
BODY = {"challenge": "ab" * 32, "user": "a@b.test", "purpose": "login"}


class FakeQuoter:
    def __init__(self):
        self.enrolled = True
        self.calls = []

    def has_key(self):
        return self.enrolled

    def quote(self, qualifying_data, create):
        if not self.enrolled and not create:
            raise agent.NotEnrolled()
        self.calls.append((qualifying_data, create))
        return {"public": "00", "attest": "11", "signature": "22", "pcrs": {}}


@pytest.fixture()
def running():
    quoter = FakeQuoter()
    server = agent.make_server(ORIGIN, quoter, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], quoter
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
    server = agent.make_server(ORIGIN, FakeQuoter(), port=0)
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()


def test_quote_covers_purpose_user_site_and_challenge(running):
    port, quoter = running
    status, headers, payload = call(port)
    assert status == 200 and payload["signature"] == "22"
    assert headers["Access-Control-Allow-Origin"] == ORIGIN
    expected = protocol.binding("login", "a@b.test", ORIGIN, BODY["challenge"])
    assert quoter.calls == [(expected, False)]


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


def test_key_is_only_created_for_enrollment(running):
    port, quoter = running
    quoter.enrolled = False
    status, _, payload = call(port)
    assert (status, payload["error"]) == (409, "not_enrolled")
    assert call(port, body={**BODY, "purpose": "enroll"})[0] == 200
    assert quoter.calls[-1][1] is True


def test_preflight_allows_only_the_site(running):
    port, _ = running
    status, headers, _ = call(port, method="OPTIONS", body=None)
    assert status == 204
    assert headers["Access-Control-Allow-Origin"] == ORIGIN
    assert headers["Access-Control-Allow-Private-Network"] == "true"
    assert call(port, method="OPTIONS", body=None, origin="https://evil.example.test")[0] == 403


def test_status_and_unknown_paths(running):
    port, _ = running
    assert call(port, method="GET", path="/status", body=None)[2]["enrolled"] is True
    assert call(port, method="GET", path="/key", body=None)[0] == 404
    assert call(port, path="/sign")[0] == 404


def test_agent_binding_matches_the_authority():
    args = ("enroll", "someone@x.test", ORIGIN, "cd" * 32)
    assert agent.binding(*args) == protocol.binding(*args)
    assert agent.PCR_INDICES == protocol.PCR_INDICES


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows TPM Base Services")
def test_real_agent_quote_is_accepted_by_the_server(tmp_path):
    from tpm2 import TpmError

    quoter = agent.TpmQuoter(tmp_path / "key.json")
    value = protocol.binding("enroll", "a@b.test", ORIGIN, "ef" * 32)
    with pytest.raises(agent.NotEnrolled):
        quoter.quote(value, create=False)
    try:
        first = quoter.quote(value, create=True)
    except (TpmError, OSError, ctypes.ArgumentError) as error:
        pytest.skip(f"no usable TPM: {error}")

    public = bytes.fromhex(first["public"])
    baseline = verify_quote(first, public_area=public, qualifying_data=value, baseline=None)

    # The saved key reloads in a new TPM session and keeps its identity.
    later = protocol.binding("login", "a@b.test", ORIGIN, "01" * 32)
    second = agent.TpmQuoter(tmp_path / "key.json").quote(later, create=False)
    assert second["public"] == first["public"]
    verify_quote(second, public_area=public, qualifying_data=later, baseline=baseline)
