"""The one-click installer's file handling (run in a temporary folder)."""

import json
import os
import subprocess
import sys

import pytest

import agent_install as installer

ORIGIN = "https://erp.example.test"


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    return tmp_path / "ChaoticAgent"


@pytest.fixture()
def package(tmp_path):
    exe = tmp_path / "setup.exe"
    exe.write_bytes(b"MZ-first-version")
    return exe


def test_install_copies_the_program_and_records_the_site(home, package):
    installed = installer.install(ORIGIN + "/", package, autostart=False, start=False)
    assert installed == home / "chaotic-agent.exe"
    assert installed.read_bytes() == b"MZ-first-version"
    assert json.loads((home / "config.json").read_text()) == {"origin": ORIGIN}


def test_installing_again_upgrades_and_keeps_the_device_key(home, package):
    installer.install(ORIGIN, package, autostart=False, start=False)
    (home / "key.json").write_text("{}")
    package.write_bytes(b"MZ-second-version")
    installer.install("https://other.example.test", package, autostart=False, start=False)
    assert (home / "chaotic-agent.exe").read_bytes() == b"MZ-second-version"
    assert json.loads((home / "config.json").read_text())["origin"] == "https://other.example.test"
    assert (home / "key.json").exists()


@pytest.mark.parametrize("origin", [
    "", "http://public.example.test", "ftp://x.test", "https://", "javascript:alert(1)",
    "https://a.test/path", "https://a.test evil", "https://user@a.test",
])
def test_unsafe_site_addresses_are_refused(home, package, origin):
    with pytest.raises(ValueError):
        installer.install(origin, package, autostart=False, start=False)
    assert not home.exists()


def test_local_development_address_is_allowed(home, package):
    installer.install("http://localhost:8000", package, autostart=False, start=False)


def test_uninstall_removes_the_program_but_keeps_the_key(home, package):
    installer.install(ORIGIN, package, autostart=False, start=False)
    (home / "key.json").write_text("{}")
    installer.uninstall(registry=False)
    assert not (home / "config.json").exists()
    assert (home / "key.json").exists()


def test_stop_only_ends_the_agent_not_other_programs(home, package):
    installer.install(ORIGIN, package, autostart=False, start=False)
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        (home / "agent.pid").write_text(str(other.pid))     # stale or reused id
        installer.stop_running()
        assert other.poll() is None, "an unrelated program was ended"
    finally:
        other.kill()


def test_pid_file_with_garbage_is_ignored(home, package):
    installer.install(ORIGIN, package, autostart=False, start=False)
    (home / "agent.pid").write_text("not a number")
    installer.stop_running()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows registry")
def test_autostart_entry_is_written_and_removed(home, package):
    import winreg

    name = "ChaoticAgentTest"
    try:
        exe = installer.install(ORIGIN, package, autostart=False, start=False)
        installer.set_autostart(exe, value_name=name)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, installer.RUN_KEY) as key:
            assert winreg.QueryValueEx(key, name)[0] == f'"{exe}" --serve'
    finally:
        installer.clear_autostart(value_name=name)
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, installer.RUN_KEY) as key:
        with pytest.raises(FileNotFoundError):
            winreg.QueryValueEx(key, name)
