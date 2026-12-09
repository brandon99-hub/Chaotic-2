"""
Constants and encodings shared by the authority, the agent and the browser.
agent/server.py and the Frappe login script repeat these; tests compare them.
"""

import hashlib

SNARK_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617

PCR_INDICES = (0, 1, 2, 3, 7)
KDF_ITERATIONS = 600_000            # PBKDF2-HMAC-SHA256, run in the browser
# How the browser turns the password into X: an RFC 9497 OPRF (P256-SHA256)
# with the authority's per-user key, then PBKDF2 over the OPRF output.
# Accounts made before it have kdf "pbkdf2" and must be set up again.
KDF_SCHEME = "oprf-p256-pbkdf2"
PURPOSES = ("login", "enroll", "reset")


def binding(purpose: str, user: str, origin: str, challenge: str) -> bytes:
    """
    The 32 bytes both proofs must cover. Fields are length-prefixed so that
    no two different inputs encode to the same message.
    """
    message = b"chaotic-binding-v1"
    for field in (purpose, user, origin, challenge):
        encoded = field.encode("utf-8")
        message += len(encoded).to_bytes(4, "big") + encoded
    return hashlib.sha256(message).digest()


def binding_field(value: bytes) -> str:
    """The binding as the circuit's public `challenge` input."""
    return str(int.from_bytes(value, "big") % SNARK_FIELD)
