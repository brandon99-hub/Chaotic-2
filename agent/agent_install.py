"""
Installing and removing the agent for the current Windows user.

No administrator rights are needed: everything lives under
%LOCALAPPDATA%\\ChaoticAgent and HKEY_CURRENT_USER.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

APP_NAME = "ChaoticAgent"
EXE_NAME = "chaotic-agent.exe"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ChaoticAgent"
VERSION = "2.0.0"

_NO_WINDOW = 0x08000000
_DETACHED = 0x00000008


def root() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / APP_NAME


def clean_origin(value: str) -> str:
    """The site address, or ValueError. Plain https, or http for localhost."""
    parts = urlsplit((value or "").strip())
    host = parts.hostname or ""
    local = host in ("localhost", "127.0.0.1") or host.endswith(".localhost")
    safe = (
        host
        and parts.scheme in ("https", "http")
        and (parts.scheme == "https" or local)
        and parts.path in ("", "/")
        and not (parts.query or parts.fragment or parts.username or parts.password)
        and re.fullmatch(r"[A-Za-z0-9.-]+", host)
    )
    if not safe:
        raise ValueError("The site address is not valid.")
    return f"{parts.scheme}://{parts.netloc.lower()}"


# -- running agent -------------------------------------------------------------

def write_pid() -> None:
    root().mkdir(parents=True, exist_ok=True)
    (root() / "agent.pid").write_text(str(os.getpid()))


def _is_agent(pid: int) -> bool:
    """True only if this process id currently belongs to the agent program."""
    result = subprocess.run(
        ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
        capture_output=True, text=True, creationflags=_NO_WINDOW,
    )
    return EXE_NAME.lower() in result.stdout.lower()


def stop_running() -> None:
    try:
        pid = int((root() / "agent.pid").read_text().strip())
    except (OSError, ValueError):
        return
    if pid != os.getpid() and _is_agent(pid):
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True,
                       creationflags=_NO_WINDOW)


def _start(exe: Path) -> None:
    subprocess.Popen(
        [str(exe), "--serve"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True, creationflags=_DETACHED | _NO_WINDOW,
    )


# -- registry ------------------------------------------------------------------

def set_autostart(exe: Path, value_name: str = APP_NAME) -> None:
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, f'"{exe}" --serve')


def clear_autostart(value_name: str = APP_NAME) -> None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, value_name)
    except FileNotFoundError:
        pass


def _set_uninstall_entry(exe: Path) -> None:
    """Lists the agent under Windows Settings > Installed apps."""
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as key:
        for name, value in (
            ("DisplayName", "Chaotic sign-in agent"),
            ("DisplayVersion", VERSION),
            ("Publisher", "Chaotic"),
            ("UninstallString", f'"{exe}" --uninstall'),
            ("InstallLocation", str(exe.parent)),
        ):
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)


def _clear_uninstall_entry() -> None:
    import winreg

    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except FileNotFoundError:
        pass


# -- install and remove --------------------------------------------------------

def install(origin: str, source: Path, *, autostart: bool = True, start: bool = True) -> Path:
    """Copy `source` into place, record the site, and optionally start it."""
    origin = clean_origin(origin)
    folder = root()
    folder.mkdir(parents=True, exist_ok=True)
    stop_running()

    target = folder / EXE_NAME
    if Path(source).resolve() != target.resolve():       # not already running from there
        shutil.copyfile(source, target)
    (folder / "config.json").write_text(json.dumps({"origin": origin}), encoding="utf-8")
    if autostart:
        set_autostart(target)
        _set_uninstall_entry(target)
    if start:
        _start(target)
    return target


def uninstall(*, registry: bool = True) -> None:
    """Remove the program and settings. The device key file is kept, so setting
    the PC up again later gives it the same identity."""
    stop_running()
    if registry:
        clear_autostart()
        _clear_uninstall_entry()
    folder = root()
    stragglers = []
    for name in (EXE_NAME, "config.json", "agent.pid"):
        try:
            (folder / name).unlink(missing_ok=True)
        except PermissionError:            # the running uninstaller itself
            stragglers.append(folder / name)
    if stragglers:
        paths = " ".join(f'"{p}"' for p in stragglers)
        subprocess.Popen(
            f"cmd /c ping -n 3 127.0.0.1 >nul & del /f /q {paths}", shell=True,
            creationflags=_DETACHED | _NO_WINDOW, close_fds=True,
        )
