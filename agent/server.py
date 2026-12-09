"""
Chaotic agent: lets one Frappe site ask this PC's TPM for a quote.

    python server.py --origin https://yoursite.frappe.cloud

Standard library only. Listens on 127.0.0.1. It signs nothing chosen by the
page except through binding(), which includes the site's own address, so a
quote made here is useless anywhere else.

The TPM key needs a PIN (agent 2.0). The agent asks for it in its own window,
which shows the site and the user; the web page never sees the PIN. The TPM
itself refuses to sign without it and counts wrong PINs towards its lockout.
Software running as the same user could still capture the PIN as it is typed.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

VERSION = "2.0.0"
DEFAULT_PORT = 8765
PCR_INDICES = (0, 1, 2, 3, 7)
PURPOSES = ("login", "enroll", "reset")
MAX_BODY = 4096
DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ChaoticAgent"


CONFIRM_SECONDS = 60            # a sign-in challenge lives 120 seconds
PIN_TRIES = 3                   # per request, before the page is told
PIN_MIN, PIN_MAX = 6, 64
# The agent stops asking after this many wrong PINs in a row, for a while, so a
# careless user never reaches the TPM's own lockout (which Windows Hello shares).
AGENT_PIN_LIMIT, AGENT_PIN_WAIT = 5, 600
QUESTIONS = {
    "login": "Sign in to\n{origin}\nas {user}?",
    "enroll": "Set up this PC to sign in to\n{origin}\nas {user}?",
    "reset": "Reset the password and keep only this PC, on\n{origin}\nfor {user}?",
}


def pin_auth(pin: str) -> bytes:
    """The TPM authorization value for a PIN (32 bytes, the most a SHA-256 key takes)."""
    import unicodedata
    return hashlib.sha256(b"chaotic-pin-v1:" + unicodedata.normalize("NFKC", pin).encode()).digest()


def pin_problem(pin: str, repeat=None):
    """Why a new PIN is not acceptable, or None. `repeat` is None when not choosing one."""
    if repeat is None:
        return None if pin else "Enter your PIN."
    if not PIN_MIN <= len(pin) <= PIN_MAX:
        return f"Choose a PIN of {PIN_MIN} to {PIN_MAX} characters."
    if not pin.isprintable():
        return "Use letters, digits and symbols only."
    if pin != repeat:
        return "The two PINs are different. Type the same PIN twice."
    return None


class PinWindows:
    """
    The agent's own PIN window. One thread owns Tk for the agent's lifetime, as
    Tk requires; requests come from the HTTP threads, one at a time.
    """

    def __init__(self):
        import queue
        self._requests = queue.Queue()
        self._thread = None
        self._lock = threading.Lock()

    def __call__(self, question: str, new: bool, error: str = None):
        """The PIN typed, or None if cancelled or not answered in time."""
        import queue
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, daemon=True)
                self._thread.start()
        answer = queue.Queue(maxsize=1)
        self._requests.put((question, new, error, answer))
        return answer.get()

    def _run(self):
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()

        def poll():
            try:
                question, new, error, answer = self._requests.get_nowait()
            except Exception:
                root.after(100, poll)
                return
            try:
                answer.put(self._window(tk, root, question, new, error))
            except Exception:
                answer.put(None)
            root.after(100, poll)

        root.after(0, poll)
        root.mainloop()

    @staticmethod
    def _window(tk, root, question, new, error):
        window = tk.Toplevel(root)
        window.title("Chaotic sign-in")
        window.resizable(False, False)
        window.attributes("-topmost", True)
        font = ("Segoe UI", 10)
        result = {"pin": None}

        tk.Label(window, text=question, justify="left", font=("Segoe UI", 11, "bold")).pack(
            padx=18, pady=(16, 8), anchor="w")
        tk.Label(window, justify="left", font=font, text=(
            f"Choose a PIN for this PC ({PIN_MIN} or more characters).\n"
            "You will type it here each time you sign in." if new
            else "Enter this PC's Chaotic PIN.")).pack(padx=18, anchor="w")
        first = tk.Entry(window, show="\u2022", width=32, font=font)
        first.pack(padx=18, pady=(8, 0), anchor="w")
        second = None
        if new:
            tk.Label(window, text="Type it again:", font=font).pack(padx=18, pady=(8, 0), anchor="w")
            second = tk.Entry(window, show="\u2022", width=32, font=font)
            second.pack(padx=18, pady=(4, 0), anchor="w")
        message = tk.Label(window, text=error or "", fg="#b00020", font=font, justify="left",
                           wraplength=360)
        message.pack(padx=18, pady=(8, 0), anchor="w")
        tk.Label(window, font=("Segoe UI", 9), fg="#555555", justify="left", wraplength=360, text=(
            "Cancel if you did not just ask for this on that website. "
            "The website never sees this PIN.")).pack(padx=18, pady=(6, 0), anchor="w")

        def ok(_event=None):
            pin = first.get()
            problem = pin_problem(pin, second.get() if second is not None else None)
            if problem:
                message.config(text=problem)
                return
            result["pin"] = pin
            window.destroy()

        def cancel(_event=None):
            if window.winfo_exists():
                window.destroy()

        buttons = tk.Frame(window)
        buttons.pack(padx=18, pady=14, anchor="e")
        tk.Button(buttons, text="Cancel", width=10, command=cancel).pack(side="right", padx=(8, 0))
        tk.Button(buttons, text="OK", width=10, command=ok, default="active").pack(side="right")
        window.bind("<Return>", ok)
        window.bind("<Escape>", cancel)
        window.protocol("WM_DELETE_WINDOW", cancel)
        window.after(CONFIRM_SECONDS * 1000, cancel)

        def bring_forward():
            window.deiconify()
            window.lift()
            window.focus_force()
            first.focus_force()

        window.after(50, bring_forward)
        root.wait_window(window)
        return result["pin"]


def binding(purpose: str, user: str, origin: str, challenge: str) -> bytes:
    """Same encoding as backend/protocol.py (a test compares them)."""
    message = b"chaotic-binding-v1"
    for field in (purpose, user, origin, challenge):
        encoded = field.encode("utf-8")
        message += len(encoded).to_bytes(4, "big") + encoded
    return hashlib.sha256(message).digest()


class NotEnrolled(Exception):
    pass


class WrongPin(Exception):
    pass


class PinLocked(Exception):
    """`by` is "agent" (too many wrong PINs here, for a while) or "tpm" (the TPM's lockout)."""

    def __init__(self, by: str):
        super().__init__(by)
        self.by = by


class TpmQuoter:
    """
    One attestation key per PC user, which needs the PIN. The file holds the key
    wrapped by the TPM's storage root key; it is useless on any other machine,
    and on this one without the PIN.
    """

    def __init__(self, key_path: Path):
        self.key_path = Path(key_path)
        self.failures_path = self.key_path.with_name("pin_failures.json")
        self._lock = threading.Lock()

    def _stored(self):
        try:
            stored = json.loads(self.key_path.read_text())
            return bytes.fromhex(stored["private"]), bytes.fromhex(stored["public"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def has_key(self) -> bool:
        """A PIN key is set up. A key from agent 1.x (no PIN) does not count."""
        from tpm2 import ATTR_NO_DA
        stored = self._stored()
        return bool(stored) and not int.from_bytes(stored[1][4:8], "big") & ATTR_NO_DA

    # -- the agent's own count of wrong PINs --------------------------------

    def _failures(self):
        try:
            data = json.loads(self.failures_path.read_text())
            return int(data["count"]), float(data["last"])
        except (OSError, ValueError, KeyError, TypeError):
            return 0, 0.0

    def _set_failures(self, count):
        if count:
            self.failures_path.write_text(json.dumps({"count": count, "last": time.time()}))
        else:
            self.failures_path.unlink(missing_ok=True)

    def check_not_locked(self):
        count, last = self._failures()
        if count >= AGENT_PIN_LIMIT and time.time() - last < AGENT_PIN_WAIT:
            raise PinLocked("agent")

    # -- the TPM --------------------------------------------------------------

    def _create(self, tpm, auth):
        from tpm2 import STORAGE_ROOT_KEY, attestation_key_template

        private, public = tpm.create(STORAGE_ROOT_KEY, attestation_key_template(), auth=auth)
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.key_path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"private": private.hex(), "public": public.hex()}))
        os.replace(temporary, self.key_path)
        self._set_failures(0)
        return private, public

    def quote(self, qualifying_data: bytes, pin: str, new_key: bool = False) -> dict:
        """
        Sign with the PIN key. `new_key` first replaces any key with a new one
        needing `pin` (setting up, or a forgotten PIN via password reset).
        """
        from tpm2 import STORAGE_ROOT_KEY, Reader, Tpm, TpmError

        auth = pin_auth(pin)
        with self._lock:
            if not new_key:
                if not self.has_key():
                    raise NotEnrolled()
                self.check_not_locked()
            with Tpm() as tpm:
                private, public = self._create(tpm, auth) if new_key else self._stored()
                handle = tpm.load(STORAGE_ROOT_KEY, private, public)
                try:
                    # Retry if a PCR is extended between reading and quoting.
                    for _ in range(3):
                        pcrs = tpm.pcr_read(PCR_INDICES)
                        try:
                            attest, signature = tpm.quote(handle, qualifying_data, PCR_INDICES,
                                                          auth=auth)
                        except TpmError as error:
                            if error.wrong_pin:
                                count, _ = self._failures()
                                self._set_failures(count + 1)
                                raise WrongPin() from None
                            if error.locked_out:
                                raise PinLocked("tpm") from None
                            raise
                        digest = hashlib.sha256(b"".join(pcrs[i] for i in PCR_INDICES)).digest()
                        if Reader(attest[-34:]).sized() == digest:
                            break
                finally:
                    tpm.flush(handle)
            self._set_failures(0)

        return {
            "public": public.hex(),
            "attest": attest.hex(),
            "signature": signature.hex(),
            "pcrs": {str(i): value.hex() for i, value in pcrs.items()},
        }


def make_server(origin: str, quoter, port: int = DEFAULT_PORT,
                ask_pin=None) -> ThreadingHTTPServer:
    """`ask_pin(question, new, error)` returns the PIN typed, or None (cancelled)."""
    ask_pin = ask_pin or PinWindows()
    origin = origin.rstrip("/").lower()
    asking = threading.Lock()               # one question on screen at a time

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *args):       # pythonw has no stderr
            pass

        def _trusted(self) -> bool:
            port_number = self.server.server_address[1]
            hosts = {f"127.0.0.1:{port_number}", f"localhost:{port_number}"}
            return self.headers.get("Host") in hosts and self.headers.get("Origin") == origin

        def _send(self, status, payload=None, cors=True):
            body = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            if cors:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Allow-Private-Network", "true")
                self.send_header("Vary", "Origin")
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            if not self._trusted():
                return self._send(403, cors=False)
            self._send(204)

        def do_GET(self):
            if not self._trusted():
                return self._send(403, {"error": "forbidden"}, cors=False)
            if self.path != "/status":
                return self._send(404, {"error": "not_found"})
            self._send(200, {"agent": "chaotic", "version": VERSION, "pin": True,
                             "enrolled": quoter.has_key()})

        def do_POST(self):
            if not self._trusted():
                return self._send(403, {"error": "forbidden"}, cors=False)
            if self.path != "/quote":
                return self._send(404, {"error": "not_found"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._send(400, {"error": "bad_request"})
            if not 0 < length <= MAX_BODY:
                return self._send(413, {"error": "bad_request"})
            # Read the body before refusing anything else: on Windows, closing with
            # unread data resets the connection and the caller never sees the answer.
            raw = self.rfile.read(length)
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                return self._send(415, {"error": "bad_request"})
            try:
                request = json.loads(raw)
                challenge, user, purpose = request["challenge"], request["user"], request["purpose"]
                # The user is shown in the question: no spaces, line breaks or
                # invisible characters that could reword it.
                valid = (purpose in PURPOSES
                         and isinstance(user, str) and 0 < len(user) <= 254
                         and user.isprintable() and not any(c.isspace() for c in user)
                         and isinstance(challenge, str) and re.fullmatch(r"[0-9a-f]{64}", challenge))
            except (ValueError, KeyError, TypeError):
                valid = False
            if not valid:
                return self._send(400, {"error": "bad_request"})

            # A new PIN and key when resetting, or setting up a PC without a PIN key;
            # otherwise the PIN of the key this PC already has.
            new_key = purpose == "reset" or (purpose == "enroll" and not quoter.has_key())
            try:
                if purpose == "login" and not quoter.has_key():
                    raise NotEnrolled()             # nothing to ask about
                if not new_key:
                    quoter.check_not_locked()
                if not asking.acquire(blocking=False):
                    return self._send(429, {"error": "busy"})
                try:
                    result, waited = self._ask_and_sign(purpose, user, challenge, new_key)
                finally:
                    asking.release()
            except NotEnrolled:
                return self._send(409, {"error": "not_enrolled"})
            except PinLocked as error:
                return self._send(423, {"error": "pin_locked" if error.by == "agent" else "tpm_locked"})
            except Exception as error:      # report TPM trouble to the page
                return self._send(500, {"error": "tpm_error", "detail": str(error)})
            if result in ("declined", "wrong_pin"):
                return self._send(403, {"error": result})
            result["confirm_ms"] = waited       # lets timings leave the typing out
            self._send(200, result)

        def _ask_and_sign(self, purpose, user, challenge, new_key):
            question = QUESTIONS[purpose].format(origin=origin, user=user)
            value = binding(purpose, user, origin, challenge)
            waited, error = 0, None
            for attempt in range(PIN_TRIES):
                started = time.monotonic()
                pin = ask_pin(question, new_key, error)
                waited += int((time.monotonic() - started) * 1000)
                if pin is None:
                    return "declined", waited
                try:
                    return quoter.quote(value, pin, new_key=new_key), waited
                except WrongPin:
                    left = PIN_TRIES - attempt - 1
                    error = (f"Wrong PIN. {left} more {'try' if left == 1 else 'tries'}. Forgot it? "
                             "Use \"I forgot my password\" on the website's My devices page.")
            return "wrong_pin", waited

    class Server(ThreadingHTTPServer):
        allow_reuse_address = False         # one agent per port

    return Server(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", help="the Frappe site, e.g. https://yoursite.frappe.cloud")
    arguments = parser.parse_args()

    origin = arguments.origin
    config = DATA_DIR / "config.json"
    if not origin and config.exists():
        origin = json.loads(config.read_text(encoding="utf-8-sig"))["origin"]
    if not origin:
        parser.error("give --origin or run install.ps1 first")

    make_server(origin, TpmQuoter(DATA_DIR / "key.json")).serve_forever()


if __name__ == "__main__":
    main()
