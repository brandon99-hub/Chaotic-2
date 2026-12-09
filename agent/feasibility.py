"""
Step 0 gate: can this PC produce a verifiable TPM quote without admin rights?

Reads PCRs 0,1,2,3,7, creates a restricted signing key under the storage root
key, quotes a fresh nonce, verifies the result independently of the TPM, and
flushes the key. Nothing persistent is written to the TPM or to disk.

Then the PIN key (agent 2.0): a key that needs a PIN and is covered by the
TPM's dictionary-attack lockout. It must sign with the right PIN and refuse a
wrong one. That one wrong try adds 1 to the TPM's failure counter, which the
TPM forgets again after its lockout interval.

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
    ATTESTATION_KEY_ATTRIBUTES, STORAGE_ROOT_KEY, TPM_PT_LOCKOUT_COUNTER, TPM_PT_LOCKOUT_INTERVAL,
    TPM_PT_MAX_AUTH_FAIL, Reader, Tpm, TpmError, attestation_key_template, pcr_selection,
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
            private, public = tpm.create(STORAGE_ROOT_KEY,
                                         attestation_key_template(ATTESTATION_KEY_ATTRIBUTES))

            step = "load attestation key"
            handle = tpm.load(STORAGE_ROOT_KEY, private, public)

            step = "quote"
            nonce = os.urandom(32)
            attest, signature = tpm.quote(handle, nonce, PCRS)
            tpm.flush(handle)

            step = "PIN key"
            pin_results = pin_key_checks(tpm)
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
    results += pin_results
    print("RESULT:", "feasible" if all(results) else "NOT feasible")
    return 0 if all(results) else 1


def pin_key_checks(tpm) -> list:
    counter = tpm.get_property(TPM_PT_LOCKOUT_COUNTER)
    print(f"PIN key. TPM lockout: {counter} recent failures, locks at "
          f"{tpm.get_property(TPM_PT_MAX_AUTH_FAIL)}, forgets one every "
          f"{tpm.get_property(TPM_PT_LOCKOUT_INTERVAL)} s")
    pin = hashlib.sha256(b"feasibility check PIN 1234").digest()
    private, public = tpm.create(STORAGE_ROOT_KEY, attestation_key_template(), auth=pin)
    handle = tpm.load(STORAGE_ROOT_KEY, private, public)
    try:
        nonce = os.urandom(32)
        attest, signature = tpm.quote(handle, nonce, PCRS, auth=pin)
        try:
            tpm.quote(handle, nonce, PCRS, auth=hashlib.sha256(b"wrong").digest())
            refused, code = False, None
        except TpmError as error:
            refused, code = error.wrong_pin, error.code
    finally:
        tpm.flush(handle)
    attributes = int.from_bytes(public[4:8], "big")
    return [
        check("PIN key signs with the right PIN",
              signature_ok(public_key_from(public), signature, attest)),
        check(f"PIN key refuses a wrong PIN (code {code and hex(code)})", refused),
        check("PIN key is covered by the lockout (noDA clear)", not attributes & 0x400),
        check("wrong PIN was counted by the TPM",
              tpm.get_property(TPM_PT_LOCKOUT_COUNTER) == counter + 1),
    ]


if __name__ == "__main__":
    sys.exit(main())
