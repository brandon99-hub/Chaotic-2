"""
Entry point of the single-file Windows program (chaotic-agent-setup.exe).

    double-click          installs the agent for this Windows user and starts it
    --quiet               with any of these: no pop-up messages (silent install)
    chaotic-agent.exe --serve       runs the agent (started at every sign-in)
    chaotic-agent.exe --uninstall   removes it (also in Settings > Installed apps)

The site address is built into the program when it is made, so users type
nothing.
"""

import ctypes
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_install as installer  # noqa: E402


def message(text: str, problem: bool = False) -> None:
    if "--quiet" in sys.argv:                   # silent install, e.g. by an IT team
        return
    ctypes.windll.user32.MessageBoxW(0, text, "Chaotic sign-in agent", 0x10 if problem else 0x40)


def baked_origin() -> str:
    folder = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return installer.clean_origin(json.loads((folder / "site.json").read_text())["origin"])


def tpm_problem():
    """Why this PC's TPM cannot be used, or None."""
    try:
        from server import PCR_INDICES
        from tpm2 import Tpm

        with Tpm() as tpm:
            tpm.pcr_read(PCR_INDICES)
    except Exception as error:
        return str(error)
    return None


def serve() -> None:
    import server

    config = installer.root() / "config.json"
    origin = json.loads(config.read_text())["origin"] if config.exists() else baked_origin()
    try:
        httpd = server.make_server(origin, server.TpmQuoter(installer.root() / "key.json"))
    except OSError:
        return                                  # an agent is already running
    installer.write_pid()
    httpd.serve_forever()


def setup() -> int:
    try:
        origin = baked_origin()
    except Exception:
        message("This installer is damaged. Download it again from your site.", True)
        return 1
    problem = tpm_problem()
    if problem:
        message("This PC's security chip (TPM 2.0) could not be used, so it cannot be used "
                "for sign-in.\n\nDetails: " + problem, True)
        return 1
    try:
        installer.install(origin, Path(sys.executable))
    except Exception as error:
        message("The agent could not be installed.\n\nDetails: " + str(error), True)
        return 1
    message("The agent is installed and running.\n\nGo back to your browser: the page will "
            "notice it by itself.\n\nIt starts again each time you sign in to Windows. To "
            "remove it, use Settings > Apps > Installed apps.")
    return 0


def uninstall() -> int:
    installer.uninstall()
    message("The agent was removed. Your device key was kept, so setting this PC up again "
            "gives it the same identity.")
    return 0


def main() -> int:
    arguments = sys.argv[1:]
    if "--serve" in arguments:
        serve()
        return 0
    if "--uninstall" in arguments:
        return uninstall()
    return setup()


if __name__ == "__main__":
    sys.exit(main())
