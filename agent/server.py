"""
Chaotic agent: lets one Frappe site ask this PC's TPM for a quote.

    python server.py --origin https://yoursite.frappe.cloud

Standard library only. Listens on 127.0.0.1. It signs nothing chosen by the
page except through binding(), which includes the site's own address, so a
quote made here is useless anywhere else.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

VERSION = "1.0.0"
DEFAULT_PORT = 8765
PCR_INDICES = (0, 1, 2, 3, 7)
PURPOSES = ("login", "enroll", "reset")
MAX_BODY = 4096
DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ChaoticAgent"


def binding(purpose: str, user: str, origin: str, challenge: str) -> bytes:
    """Same encoding as backend/protocol.py (a test compares them)."""
    message = b"chaotic-binding-v1"
    for field in (purpose, user, origin, challenge):
        encoded = field.encode("utf-8")
        message += len(encoded).to_bytes(4, "big") + encoded
    return hashlib.sha256(message).digest()


class NotEnrolled(Exception):
    pass


class TpmQuoter:
    """
    One attestation key per PC user. The file holds the key wrapped by the
    TPM's storage root key; it is useless on any other machine.
    """

    def __init__(self, key_path: Path):
        self.key_path = Path(key_path)
        self._lock = threading.Lock()

    def has_key(self) -> bool:
        return self.key_path.exists()

    def _create(self, tpm):
        from tpm2 import STORAGE_ROOT_KEY, attestation_key_template

        private, public = tpm.create(STORAGE_ROOT_KEY, attestation_key_template())
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.key_path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"private": private.hex(), "public": public.hex()}))
        os.replace(temporary, self.key_path)
        return private, public

    def quote(self, qualifying_data: bytes, create: bool) -> dict:
        from tpm2 import STORAGE_ROOT_KEY, Reader, Tpm, TpmError

        with self._lock:
            if not self.has_key() and not create:
                raise NotEnrolled()
            with Tpm() as tpm:
                if self.has_key():
                    stored = json.loads(self.key_path.read_text())
                    private, public = bytes.fromhex(stored["private"]), bytes.fromhex(stored["public"])
                else:
                    private, public = self._create(tpm)

                try:
                    handle = tpm.load(STORAGE_ROOT_KEY, private, public)
                except TpmError:
                    if not create:
                        raise
                    # The TPM was cleared or the file came from another PC.
                    private, public = self._create(tpm)
                    handle = tpm.load(STORAGE_ROOT_KEY, private, public)
                try:
                    # Retry if a PCR is extended between reading and quoting.
                    for _ in range(3):
                        pcrs = tpm.pcr_read(PCR_INDICES)
                        attest, signature = tpm.quote(handle, qualifying_data, PCR_INDICES)
                        digest = hashlib.sha256(b"".join(pcrs[i] for i in PCR_INDICES)).digest()
                        if Reader(attest[-34:]).sized() == digest:
                            break
                finally:
                    tpm.flush(handle)

        return {
            "public": public.hex(),
            "attest": attest.hex(),
            "signature": signature.hex(),
            "pcrs": {str(i): value.hex() for i, value in pcrs.items()},
        }


def make_server(origin: str, quoter, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    origin = origin.rstrip("/").lower()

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
            self._send(200, {"agent": "chaotic", "version": VERSION, "enrolled": quoter.has_key()})

        def do_POST(self):
            if not self._trusted():
                return self._send(403, {"error": "forbidden"}, cors=False)
            if self.path != "/quote":
                return self._send(404, {"error": "not_found"})
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                return self._send(415, {"error": "bad_request"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._send(400, {"error": "bad_request"})
            if not 0 < length <= MAX_BODY:
                return self._send(413, {"error": "bad_request"})
            try:
                request = json.loads(self.rfile.read(length))
                challenge, user, purpose = request["challenge"], request["user"], request["purpose"]
                valid = (purpose in PURPOSES
                         and isinstance(user, str) and 0 < len(user) <= 254
                         and isinstance(challenge, str) and re.fullmatch(r"[0-9a-f]{64}", challenge))
            except (ValueError, KeyError, TypeError):
                valid = False
            if not valid:
                return self._send(400, {"error": "bad_request"})

            try:
                result = quoter.quote(binding(purpose, user, origin, challenge),
                                      create=purpose != "login")
            except NotEnrolled:
                return self._send(409, {"error": "not_enrolled"})
            except Exception as error:      # report TPM trouble to the page
                return self._send(500, {"error": "tpm_error", "detail": str(error)})
            self._send(200, result)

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
