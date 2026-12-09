"""
Server side of the oblivious pseudorandom function of RFC 9497, suite
P256-SHA256, OPRF mode (modeOPRF = 0x00).

The browser sends Blind(password); the authority answers with
BlindEvaluate(k_user, blinded) and never sees the password. The browser then
computes Finalize(password, blind, evaluated), a value no one can compute
without the authority's key, and feeds it to PBKDF2. So the public salt alone
no longer lets anyone prepare password guesses: each guess needs the authority.

Curve arithmetic is pycryptodome's. Only the RFC 9497 / RFC 9380 glue
(domain strings, expand_message_xmd, DeriveKeyPair) is written here, and the
tests check it against the RFC's published test vectors.
"""

import hashlib
import hmac

from Crypto.PublicKey import ECC

SUITE = "P256-SHA256"
CONTEXT = b"OPRFV1-" + bytes([0]) + b"-" + SUITE.encode()
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
ELEMENT_BYTES = 33                      # SEC1 compressed point


class OprfError(ValueError):
    pass


def _expand_message_xmd(message: bytes, dst: bytes, length: int) -> bytes:
    """RFC 9380, section 5.3.1, with SHA-256."""
    if len(dst) > 255 or length > 255 * 32:
        raise OprfError("bad expand length")
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha256(bytes(64) + message + length.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    blocks = [hashlib.sha256(b0 + b"\x01" + dst_prime).digest()]
    while len(blocks) * 32 < length:
        mixed = bytes(a ^ b for a, b in zip(b0, blocks[-1]))
        blocks.append(hashlib.sha256(mixed + bytes([len(blocks) + 1]) + dst_prime).digest())
    return b"".join(blocks)[:length]


def _hash_to_scalar(message: bytes, dst: bytes) -> int:
    """RFC 9497, section 4.3: hash_to_field with L = 48, modulo the group order."""
    return int.from_bytes(_expand_message_xmd(message, dst, 48), "big") % ORDER


def derive_key(seed: bytes, info: bytes) -> int:
    """RFC 9497, section 3.2.1, DeriveKeyPair: the secret scalar."""
    if len(seed) != 32 or len(info) > 0xFFFF:
        raise OprfError("bad seed")
    derive_input = seed + len(info).to_bytes(2, "big") + info
    for counter in range(256):
        key = _hash_to_scalar(derive_input + bytes([counter]), b"DeriveKeyPair" + CONTEXT)
        if key:
            return key
    raise OprfError("DeriveKeyPairError")


def blind_evaluate(key: int, blinded: bytes) -> bytes:
    """RFC 9497, section 3.3.1: key * blinded element, compressed."""
    if not isinstance(blinded, bytes) or len(blinded) != ELEMENT_BYTES or blinded[0] not in (2, 3):
        raise OprfError("bad element")
    try:
        point = ECC.import_key(blinded, curve_name="p256").pointQ     # checks it is on the curve
    except (ValueError, IndexError, TypeError):
        raise OprfError("bad element")
    if point.is_point_at_infinity():
        raise OprfError("bad element")
    result = point * key
    return ECC.construct(curve="p256", point_x=result.x, point_y=result.y).export_key(
        format="SEC1", compress=True)


def user_key(seed: bytes, user: str) -> int:
    """One key per user, from the authority's seed; unknown users get one too."""
    return derive_key(seed, b"chaotic-user-v1:" + user.encode("utf-8"))


def same(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
