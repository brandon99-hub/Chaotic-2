"""
Permission rules of the Frappe app's api.py, with Frappe replaced by a stub.
This does not replace a run on a real Frappe site.
"""

import importlib.util
import sys
import types
from pathlib import Path

import pytest

API_FILE = (Path(__file__).resolve().parents[2]
            / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext" / "api.py")

pytestmark = pytest.mark.skipif(not API_FILE.exists(), reason="addon submodule not checked out")

ALICE, BOB, OFF = "alice@x.test", "bob@x.test", "disabled@x.test"


class PermissionError_(Exception):
    pass


class Thrown(Exception):
    pass


class FakeCache:
    def __init__(self):
        self.store = {}

    def set_value(self, key, value, expires_in_sec=None):
        self.store[key] = value

    def get_value(self, key, expires=False):
        return self.store.get(key)

    def make_key(self, key):
        return key

    def delete(self, key):
        return 1 if self.store.pop(key, None) is not None else 0


class FakeAuthority:
    def __init__(self):
        self.calls = []
        self.login_user = ALICE
        self.fail = False
        self.counter = 0

    def request(self, method, url, json=None, params=None, headers=None, timeout=None):
        self.calls.append((method, url.split("8088")[-1], json or params, headers))
        path = url.split("8088")[-1]
        if self.fail:
            body, status = {"success": False, "error": "denied"}, 401
        elif path == "/api/challenge":
            self.counter += 1
            body, status = {"success": True, "challenge_id": f"c{self.counter}", **json}, 200
        elif path == "/api/login":
            body, status = {"success": True, "user": self.login_user}, 200
        elif path == "/api/devices":
            body, status = {"success": True, "devices": []}, 200
        else:
            body, status = {"success": True, "user": ALICE, "device_id": "d"}, 200
        return types.SimpleNamespace(status_code=status, json=lambda: body)


@pytest.fixture()
def env(monkeypatch):
    users = {ALICE: True, BOB: True, OFF: False, "Administrator": True, "Guest": True}
    cache, authority, mails, logins = FakeCache(), FakeAuthority(), [], []

    def get_value(doctype, filters, field):
        # Frappe's database matches names regardless of case.
        name = next((n for n in users if n.lower() == filters["name"].lower()), None)
        if name and users[name] and filters.get("enabled") == 1:
            return "System User" if field == "user_type" else name
        return None

    def throw(message, exc=Thrown):
        raise exc(message)

    guest_methods = set()

    def whitelist(allow_guest=False, methods=None):
        def decorate(function):
            function.allowed_methods = methods
            if allow_guest:
                guest_methods.add(function.__name__)
            return function
        return decorate

    frappe = types.ModuleType("frappe")
    frappe._ = lambda text: text
    frappe.whitelist = whitelist
    frappe.throw = throw
    frappe.PermissionError = PermissionError_
    frappe.conf = {"chaotic_api_url": "http://localhost:8088", "chaotic_api_key": "k" * 40}
    frappe.db = types.SimpleNamespace(get_value=get_value)
    frappe.cache = lambda: cache
    frappe.sendmail = lambda **kwargs: mails.append(kwargs)
    frappe.enqueue = lambda method, queue=None, **kwargs: method(**kwargs)
    frappe.only_for = lambda role: throw(role, PermissionError_)
    frappe.local = types.SimpleNamespace(
        login_manager=types.SimpleNamespace(login_as=logins.append))

    rate_limiter = types.ModuleType("frappe.rate_limiter")
    rate_limiter.rate_limit = lambda **kwargs: (lambda function: function)
    utils = types.ModuleType("frappe.utils")
    utils.get_url = lambda path: f"https://erp.example.test{path}"
    requests = types.ModuleType("requests")
    requests.request = authority.request
    requests.RequestException = ConnectionError

    for name, module in (("frappe", frappe), ("frappe.rate_limiter", rate_limiter),
                         ("frappe.utils", utils), ("requests", requests)):
        monkeypatch.setitem(sys.modules, name, module)

    spec = importlib.util.spec_from_file_location("chaotic_api_under_test", API_FILE)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)

    return types.SimpleNamespace(api=api, cache=cache, authority=authority, mails=mails,
                                 logins=logins, guest_methods=guest_methods)


def token_from(mail):
    return mail["message"].split("#token=")[1].split('"')[0]


def session_for(env, user=ALICE):
    env.api.request_device_link(user)
    return env.api.confirm_device_link(token_from(env.mails[-1]))["session"]


def test_dangerous_old_methods_are_gone(env):
    for name in ("chaotic_proxy", "chaotic_signup", "chaotic_get_attestation", "chaotic_verify",
                 "chaotic_discover", "chaotic_rename_device", "ensure_custom_fields"):
        assert not hasattr(env.api, name), name


def test_guest_methods_are_exactly_these_and_post_only(env):
    assert env.guest_methods == {
        "request_device_link", "confirm_device_link", "device_challenge", "device_submit",
        "device_list", "device_revoke", "login_challenge", "login",
    }
    for name in env.guest_methods:
        assert getattr(env.api, name).allowed_methods == ["POST"], name


def test_link_goes_only_to_enabled_ordinary_users(env):
    replies = [env.api.request_device_link(who)
               for who in (ALICE, "nobody@x.test", OFF, "Administrator", "Guest", "")]
    assert all(reply == replies[0] for reply in replies)
    assert [mail["recipients"] for mail in env.mails] == [[ALICE]]


def test_link_keeps_the_token_out_of_server_logs_and_the_cache(env):
    env.api.request_device_link(ALICE)
    token = token_from(env.mails[0])
    assert "/chaotic-devices#token=" in env.mails[0]["message"]
    assert not any(token in key for key in env.cache.store)


def test_link_works_once(env):
    env.api.request_device_link(ALICE)
    token = token_from(env.mails[0])
    assert env.api.confirm_device_link(token)["user"] == ALICE
    with pytest.raises(PermissionError_):
        env.api.confirm_device_link(token)


@pytest.mark.parametrize("session", ["", None, "made-up"])
def test_device_management_needs_a_link_session(env, session):
    for call in (lambda: env.api.device_list(session),
                 lambda: env.api.device_revoke(session, "d"),
                 lambda: env.api.device_challenge(session, "enroll"),
                 lambda: env.api.device_submit(session, "enroll", "c1", "{}", "[]", "{}")):
        with pytest.raises(PermissionError_):
            call()
    assert env.authority.calls == []


def test_user_always_comes_from_the_session(env):
    session = session_for(env)
    env.api.device_list(session)
    env.api.device_revoke(session, "d1")
    env.api.device_challenge(session, "enroll")
    assert [call[2]["user"] for call in env.authority.calls] == [ALICE, ALICE, ALICE]
    assert env.authority.calls[0][3]["X-Chaotic-Key"] == "k" * 40


def test_session_cannot_answer_someone_elses_challenge(env):
    alice, bob = session_for(env, ALICE), session_for(env, BOB)
    issued = env.api.device_challenge(alice, "enroll")
    with pytest.raises(PermissionError_):
        env.api.device_submit(bob, "enroll", issued["challenge_id"], "{}", "[]", "{}")


def test_device_session_cannot_log_in_or_request_login_challenges(env):
    session = session_for(env)
    with pytest.raises(Thrown):
        env.api.device_challenge(session, "login")
    assert env.logins == []


def test_login_creates_a_session_only_after_the_authority_agrees(env):
    assert env.api.login("c1", "{}", "[]", "{}")["success"] is True
    assert env.logins == [ALICE]
    env.authority.fail = True
    assert env.api.login("c2", "{}", "[]", "{}") == {"success": False, "error": "denied"}
    assert env.logins == [ALICE]


@pytest.mark.parametrize("user", [OFF, "Administrator", "nobody@x.test"])
def test_ineligible_users_are_never_logged_in(env, user):
    env.authority.login_user = user
    assert env.api.login("c1", "{}", "[]", "{}")["success"] is False
    assert env.logins == []


def test_dashboard_data_is_for_system_managers(env):
    for call in (env.api.get_chaotic_benchmarks, env.api.get_chaotic_health):
        with pytest.raises(PermissionError_):
            call()
