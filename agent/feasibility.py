"""
Step 0 gate: can this PC produce a verifiable TPM quote without admin rights?

Reads PCRs 0,1,2,3,7, creates a restricted signing key under the storage root
key, quotes a fresh nonce, verifies the result independently of the TPM, and
flushes the key. Nothing persistent is written to the TPM or to disk.

    python agent/feasibility.py
"""

import ctypes
import hashlib
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, str(Path(__file__).parent))
from tpm2 import (  # noqa: E402
    STORAGE_ROOT_KEY, Reader, Tpm, TpmError, attestation_key_template, pcr_selection,
)

PCRS = [0, 1, 2, 3, 7]


def public_key_from(public: bytes):
    # The 2048-bit modulus is the last field of an RSA TPMT_PUBLIC.
    return rsa.RSAPublicNumbers(65537, int.from_bytes(public[-256:], "big")).public_key()


def check(label: str, ok: bool) -> bool:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    return ok


def signature_ok(key, signature: bytes, message: bytes) -> bool:
    try:
        key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def main() -> int:
    print(f"Running as administrator: {bool(ctypes.windll.shell32.IsUserAnAdmin())}")
    step = "open TPM"
    try:
        with Tpm() as tpm:
            step = "read PCRs"
            values = tpm.pcr_read(PCRS)
            for index, value in values.items():
                note = "  (all zero)" if not any(value) else ""
                print(f"  PCR {index}: {value.hex()}{note}")

            step = "read storage root key"
            tpm.read_public(STORAGE_ROOT_KEY)

            step = "create attestation key"
            private, public = tpm.create(STORAGE_ROOT_KEY, attestation_key_template())

            step = "load attestation key"
            handle = tpm.load(STORAGE_ROOT_KEY, private, public)

            step = "quote"
            nonce = os.urandom(32)
            attest, signature = tpm.quote(handle, nonce, PCRS)
            tpm.flush(handle)
    except TpmError as error:
        print(f"FAILED at step '{step}': {error}")
        return 1

    reader = Reader(attest)
    magic, kind = reader.u32(), reader.u16()
    reader.sized()                          # signer name
    extra_data = reader.sized()
    reader.take(17 + 8)                     # clock info, firmware version
    selection = reader.take(len(pcr_selection(PCRS)))
    digest = reader.sized()

    key = public_key_from(public)
    tampered = attest[:-1] + bytes([attest[-1] ^ 1])
    results = [
        check("signature verifies", signature_ok(key, signature, attest)),
        check("altered quote is rejected", not signature_ok(key, signature, tampered)),
        check("generated inside a TPM, type is quote", magic == 0xFF544347 and kind == 0x8018),
        check("carries our nonce", extra_data == nonce),
        check("covers PCRs 0,1,2,3,7", selection == pcr_selection(PCRS)),
        check("PCR digest matches values read",
              digest == hashlib.sha256(b"".join(values[i] for i in PCRS)).digest()),
    ]
    print(f"Wrapped private blob: {len(private)} bytes, public area: {len(public)} bytes")
    print("RESULT:", "feasible" if all(results) else "NOT feasible")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
