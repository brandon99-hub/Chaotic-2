"""
Server-side verification of a TPM 2.0 quote.

A quote is accepted only if
  * the enrolled key is a restricted, TPM-generated, non-duplicable RSA-2048
    signing key (a restricted key will not sign forged TPM structures),
  * its RSASSA-SHA256 signature over the attestation verifies,
  * the attestation is a TPM-generated quote carrying the expected challenge,
  * it covers exactly the required PCRs and the reported values hash to the
    signed digest, and
  * when a baseline is given, every PCR equals it.

Setting up a PC additionally needs a PIN key (pin_protected): usable only
with its authorization value (the agent's PIN), and covered by the TPM's
dictionary-attack lockout. The TPM does not reveal whether that value is
empty, so this relies on an honest agent at setup, like the rest of it.

Enrollment is trust-on-first-use: the TPM manufacturer's endorsement
certificate is not checked, so this does not prove the key is in real hardware.
"""

import hashlib
import hmac
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from protocol import PCR_INDICES

_ALG_RSA, _ALG_SHA256, _ALG_NULL, _ALG_RSASSA = 0x0001, 0x000B, 0x0010, 0x0014
_TPM_GENERATED = 0xFF544347
_ST_ATTEST_QUOTE = 0x8018

_FIXED_TPM = 0x00000002
_FIXED_PARENT = 0x00000010
_SENSITIVE_DATA_ORIGIN = 0x00000020
_USER_WITH_AUTH = 0x00000040
_NO_DA = 0x00000400
_RESTRICTED = 0x00010000
_DECRYPT = 0x00020000
_SIGN = 0x00040000
_REQUIRED = _FIXED_TPM | _FIXED_PARENT | _SENSITIVE_DATA_ORIGIN | _RESTRICTED | _SIGN


class QuoteError(ValueError):
    """For pcr_mismatch, `changed` lists the PCRs that differ and `values` the reported ones."""

    def __init__(self, reason: str, changed=(), values=None):
        super().__init__(reason)
        self.reason = reason
        self.changed = list(changed)
        self.values = values


def changed_pcrs(baseline: dict, values: dict) -> list:
    """Indices whose value differs or is missing on either side, in number order."""
    return sorted((i for i in set(baseline) | set(values) if baseline.get(i) != values.get(i)), key=int)


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, length: int) -> bytes:
        if self.pos + length > len(self.data):
            raise QuoteError("malformed")
        chunk = self.data[self.pos:self.pos + length]
        self.pos += length
        return chunk

    def number(self, fmt: str) -> int:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def sized(self) -> bytes:
        return self.take(self.number(">H"))

    def done(self) -> bool:
        return self.pos == len(self.data)


def device_id(public_area: bytes) -> str:
    """Stable identifier of an enrolled key."""
    return hashlib.sha256(public_area).hexdigest()


def pin_protected(public_area: bytes) -> bool:
    """
    The key can be used only with its password (userWithAuth, and no policy
    that could stand in for it), and wrong passwords count towards the TPM's
    lockout (noDA clear).
    """
    reader = _Reader(public_area)
    try:
        reader.number(">H"), reader.number(">H")
        attributes, policy = reader.number(">I"), reader.sized()
    except ValueError:
        return False
    return bool(attributes & _USER_WITH_AUTH) and not attributes & _NO_DA and policy == b""


def load_public_key(public_area: bytes):
    """Parse a TPMT_PUBLIC and require the attributes of an attestation key."""
    reader = _Reader(public_area)
    kind, name_alg, attributes = reader.number(">H"), reader.number(">H"), reader.number(">I")
    reader.sized()                                      # authPolicy
    symmetric, scheme = reader.number(">H"), reader.number(">H")
    scheme_hash, bits = reader.number(">H"), reader.number(">H")
    exponent = reader.number(">I") or 65537
    modulus = reader.sized()

    suitable = (
        reader.done()
        and (kind, name_alg) == (_ALG_RSA, _ALG_SHA256)
        and attributes & _REQUIRED == _REQUIRED
        and not attributes & _DECRYPT
        and (symmetric, scheme, scheme_hash) == (_ALG_NULL, _ALG_RSASSA, _ALG_SHA256)
        and bits == 2048
        and exponent == 65537
        and len(modulus) == 256
        and modulus[0] & 0x80
    )
    if not suitable:
        raise QuoteError("unsuitable_key")
    return rsa.RSAPublicNumbers(exponent, int.from_bytes(modulus, "big")).public_key()


def _selection(indices) -> bytes:
    bitmap = bytearray(3)
    for index in indices:
        bitmap[index // 8] |= 1 << (index % 8)
    return struct.pack(">IHB", 1, _ALG_SHA256, 3) + bytes(bitmap)


def verify_quote(quote: dict, *, public_area: bytes, qualifying_data: bytes, baseline) -> dict:
    """Return the verified PCR values as {"index": hex}; raise QuoteError."""
    key = load_public_key(public_area)
    try:
        attest = bytes.fromhex(quote["attest"])
        signature = bytes.fromhex(quote["signature"])
        reported = {str(i): bytes.fromhex(v) for i, v in quote["pcrs"].items()}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise QuoteError("malformed")

    try:
        key.verify(signature, attest, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise QuoteError("bad_signature")

    reader = _Reader(attest)
    if reader.number(">I") != _TPM_GENERATED or reader.number(">H") != _ST_ATTEST_QUOTE:
        raise QuoteError("not_a_quote")
    reader.sized()                                      # qualified signer
    extra_data = reader.sized()
    reader.take(17 + 8)                                 # clock info, firmware
    if not hmac.compare_digest(extra_data, qualifying_data):
        raise QuoteError("wrong_challenge")

    if reader.take(len(_selection(PCR_INDICES))) != _selection(PCR_INDICES):
        raise QuoteError("wrong_pcr_set")
    signed_digest = reader.sized()
    if not reader.done():
        raise QuoteError("malformed")

    expected = {str(i) for i in PCR_INDICES}
    if set(reported) != expected or any(len(v) != 32 for v in reported.values()):
        raise QuoteError("wrong_pcr_set")
    combined = b"".join(reported[str(i)] for i in sorted(PCR_INDICES))
    if hashlib.sha256(combined).digest() != signed_digest:
        raise QuoteError("pcr_digest_mismatch")

    values = {index: value.hex() for index, value in reported.items()}
    if baseline is not None and baseline != values:
        raise QuoteError("pcr_mismatch", changed_pcrs(baseline, values), values)
    return values
