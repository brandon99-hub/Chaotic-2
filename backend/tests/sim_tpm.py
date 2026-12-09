"""
Software stand-in that emits TPM 2.0 wire structures. Used by tests only: the
server has no software fallback.
"""

import hashlib
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PCRS = (0, 1, 2, 3, 7)
ATTRIBUTES = 0x00050072          # the agent's PIN key (noDA clear)
OLD_ATTRIBUTES = 0x00050472      # agents before 2.0: no PIN, no lockout


def _sized(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _selection(pcrs) -> bytes:
    bitmap = bytearray(3)
    for index in pcrs:
        bitmap[index // 8] |= 1 << (index % 8)
    return struct.pack(">IHB", 1, 0x000B, 3) + bytes(bitmap)


class SimulatedTpm:
    def __init__(self, attributes: int = ATTRIBUTES, policy: bytes = b""):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pcrs = {i: hashlib.sha256(f"boot-measurement-{i}".encode()).digest() for i in PCRS}
        modulus = self.key.public_key().public_numbers().n.to_bytes(256, "big")
        self.public_area = (
            struct.pack(">HHI", 0x0001, 0x000B, attributes)
            + _sized(policy)
            + struct.pack(">HHHHI", 0x0010, 0x0014, 0x000B, 2048, 0)
            + _sized(modulus)
        )

    def quote(self, qualifying_data: bytes, magic: int = 0xFF544347, kind: int = 0x8018,
              pcr_indices=PCRS) -> dict:
        digest = hashlib.sha256(b"".join(self.pcrs[i] for i in pcr_indices)).digest()
        attest = (
            struct.pack(">IH", magic, kind)
            + _sized(b"\x00\x0b" + b"\x11" * 32)
            + _sized(qualifying_data)
            + struct.pack(">QIIB", 1000, 1, 0, 1)
            + struct.pack(">Q", 0x0007005500000000)
            + _selection(pcr_indices)
            + _sized(digest)
        )
        signature = self.key.sign(attest, padding.PKCS1v15(), hashes.SHA256())
        return {
            "public": self.public_area.hex(),
            "attest": attest.hex(),
            "signature": signature.hex(),
            "pcrs": {str(i): self.pcrs[i].hex() for i in pcr_indices},
        }
