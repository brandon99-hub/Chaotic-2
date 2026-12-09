"""
Minimal TPM 2.0 client over Windows TPM Base Services (tbs.dll).

Only the commands the agent needs: PCR_Read, ReadPublic, Create, Load, Quote,
FlushContext and GetCapability. No third-party packages.

Keys are created as children of the Windows storage root key. The TPM returns
the private part wrapped (encrypted) by that parent, so it can be stored on
disk but only this TPM can load it.
"""

import ctypes
import struct
from ctypes import wintypes

STORAGE_ROOT_KEY = 0x81000001

ALG_RSA = 0x0001
ALG_SHA256 = 0x000B
ALG_NULL = 0x0010
ALG_RSASSA = 0x0014

ATTR_FIXED_TPM = 0x00000002
ATTR_FIXED_PARENT = 0x00000010
ATTR_SENSITIVE_DATA_ORIGIN = 0x00000020
ATTR_USER_WITH_AUTH = 0x00000040
ATTR_NO_DA = 0x00000400
ATTR_RESTRICTED = 0x00010000
ATTR_SIGN = 0x00040000

# fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA
# | restricted | sign: the key of agents before 2.0, usable without a password.
ATTESTATION_KEY_ATTRIBUTES = 0x00050472
# The same without noDA: the key needs its PIN, and the TPM counts wrong PINs
# towards its dictionary-attack lockout (shared by every such key on this TPM).
PIN_KEY_ATTRIBUTES = ATTESTATION_KEY_ATTRIBUTES & ~ATTR_NO_DA

# TPM_RC_AUTH_FAIL (wrong password for a session) and TPM_RC_LOCKOUT.
RC_AUTH_FAIL = 0x08E
RC_LOCKOUT = 0x921

TPM_PT_LOCKOUT_COUNTER = 0x20E
TPM_PT_MAX_AUTH_FAIL = 0x20F
TPM_PT_LOCKOUT_INTERVAL = 0x210

_ST_NO_SESSIONS = 0x8001
_ST_SESSIONS = 0x8002
_RS_PASSWORD = 0x40000009

_CC_CREATE = 0x00000153
_CC_LOAD = 0x00000157
_CC_QUOTE = 0x00000158
_CC_FLUSH_CONTEXT = 0x00000165
_CC_READ_PUBLIC = 0x00000173
_CC_PCR_READ = 0x0000017E
_CC_GET_CAPABILITY = 0x0000017A
_CAP_TPM_PROPERTIES = 6


class TpmError(RuntimeError):
    def __init__(self, message, code=None):
        super().__init__(message if code is None else f"{message} (code 0x{code & 0xFFFFFFFF:08X})")
        self.code = code

    @property
    def wrong_pin(self) -> bool:
        """TPM_RC_AUTH_FAIL for any session: 0x98E for the first (bits 8-11 name the session)."""
        return self.code is not None and self.code & 0xFFFFF0FF == RC_AUTH_FAIL

    @property
    def locked_out(self) -> bool:
        return self.code == RC_LOCKOUT


def sized(data: bytes) -> bytes:
    """Encode a TPM2B: 16-bit length followed by the bytes."""
    return struct.pack(">H", len(data)) + data


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, length: int) -> bytes:
        if length < 0 or self.pos + length > len(self.data):
            raise TpmError("Truncated TPM structure")
        chunk = self.data[self.pos:self.pos + length]
        self.pos += length
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def sized(self) -> bytes:
        return self.take(self.u16())


def pcr_selection(pcrs) -> bytes:
    """TPML_PCR_SELECTION for one SHA-256 bank."""
    bitmap = bytearray(3)
    for index in pcrs:
        bitmap[index // 8] |= 1 << (index % 8)
    return struct.pack(">IHB", 1, ALG_SHA256, 3) + bytes(bitmap)


def attestation_key_template(attributes: int = PIN_KEY_ATTRIBUTES) -> bytes:
    """TPMT_PUBLIC for a restricted RSA-2048 RSASSA/SHA-256 signing key."""
    return b"".join([
        struct.pack(">HHI", ALG_RSA, ALG_SHA256, attributes),
        sized(b""),                                      # authPolicy
        struct.pack(">H", ALG_NULL),                     # no symmetric cipher
        struct.pack(">HH", ALG_RSASSA, ALG_SHA256),      # signing scheme
        struct.pack(">HI", 2048, 0),                     # key bits, default exponent
        sized(b""),                                      # unique
    ])


class _ContextParams(ctypes.Structure):
    _fields_ = [("version", wintypes.UINT), ("flags", wintypes.UINT)]


class Tpm:
    """One TBS context. Transient objects live only as long as the context."""

    def __enter__(self):
        self._tbs = ctypes.WinDLL("tbs.dll")
        self._tbs.Tbsi_Context_Create.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        self._tbs.Tbsip_Submit_Command.argtypes = [
            ctypes.c_void_p, wintypes.UINT, wintypes.UINT,
            ctypes.c_char_p, wintypes.UINT,
            ctypes.c_void_p, ctypes.POINTER(wintypes.UINT),
        ]
        self._tbs.Tbsip_Context_Close.argtypes = [ctypes.c_void_p]
        for name in ("Tbsi_Context_Create", "Tbsip_Submit_Command", "Tbsip_Context_Close"):
            getattr(self._tbs, name).restype = wintypes.UINT

        params = _ContextParams(version=2, flags=0x4)    # include TPM 2.0
        self._context = ctypes.c_void_p()
        result = self._tbs.Tbsi_Context_Create(ctypes.byref(params), ctypes.byref(self._context))
        if result:
            raise TpmError("Cannot open the TPM", result)
        return self

    def __exit__(self, *exc):
        self._tbs.Tbsip_Context_Close(self._context)

    def _submit(self, command: bytes) -> bytes:
        response = ctypes.create_string_buffer(4096)
        length = wintypes.UINT(len(response))
        result = self._tbs.Tbsip_Submit_Command(
            self._context, 0, 200, command, len(command), response, ctypes.byref(length)
        )
        if result:
            raise TpmError("TPM Base Services rejected the command", result)
        return response.raw[:length.value]

    def _command(self, code, handles=(), params=b"", authorized=False, response_handles=0,
                 password=b""):
        """Run one command; return (response handles, response parameters)."""
        body = b"".join(struct.pack(">I", handle) for handle in handles)
        if authorized:
            # Password session for the first handle (empty unless the key has a PIN).
            auth = struct.pack(">IHB", _RS_PASSWORD, 0, 0) + sized(password)
            body += struct.pack(">I", len(auth)) + auth
        body += params
        tag = _ST_SESSIONS if authorized else _ST_NO_SESSIONS
        response = Reader(self._submit(struct.pack(">HII", tag, 10 + len(body), code) + body))

        response.u16()
        response.u32()
        error = response.u32()
        if error:
            raise TpmError(f"TPM command 0x{code:03X} failed", error)
        out_handles = [response.u32() for _ in range(response_handles)]
        if authorized:
            return out_handles, Reader(response.take(response.u32()))
        return out_handles, Reader(response.data[response.pos:])

    def read_public(self, handle: int) -> bytes:
        """Return the TPMT_PUBLIC of a loaded or persistent object."""
        _, out = self._command(_CC_READ_PUBLIC, [handle])
        return out.sized()

    def pcr_read(self, pcrs) -> dict:
        """Return {index: SHA-256 PCR value} for up to eight PCRs."""
        wanted = sorted(set(pcrs))
        _, out = self._command(_CC_PCR_READ, params=pcr_selection(wanted))
        out.u32()                                        # update counter
        returned = out.take(len(pcr_selection(wanted)))
        digests = [out.sized() for _ in range(out.u32())]
        if returned != pcr_selection(wanted) or len(digests) != len(wanted):
            raise TpmError("TPM did not return every requested PCR")
        return dict(zip(wanted, digests))

    def get_property(self, prop: int) -> int:
        """One TPM_PT_* value, e.g. the lockout counter."""
        _, out = self._command(_CC_GET_CAPABILITY,
                               params=struct.pack(">III", _CAP_TPM_PROPERTIES, prop, 1))
        out.u8()                                         # more data
        if out.u32() != _CAP_TPM_PROPERTIES or out.u32() < 1 or out.u32() != prop:
            raise TpmError("TPM did not return the requested property")
        return out.u32()

    def create(self, parent: int, template: bytes, auth: bytes = b""):
        """Create a child key needing `auth`; return (wrapped private blob, TPMT_PUBLIC)."""
        params = b"".join([
            sized(sized(auth) + sized(b"")),             # the key's password, no data
            sized(template),
            sized(b""),                                  # outside info
            struct.pack(">I", 0),                        # no creation PCRs
        ])
        _, out = self._command(_CC_CREATE, [parent], params, authorized=True)
        private = out.sized()
        public = out.sized()
        return private, public

    def load(self, parent: int, private: bytes, public: bytes) -> int:
        handles, _ = self._command(
            _CC_LOAD, [parent], sized(private) + sized(public),
            authorized=True, response_handles=1,
        )
        return handles[0]

    def quote(self, key: int, qualifying_data: bytes, pcrs, auth: bytes = b""):
        """Return (TPMS_ATTEST bytes, RSASSA signature) over the given PCRs."""
        params = sized(qualifying_data) + struct.pack(">H", ALG_NULL) + pcr_selection(sorted(set(pcrs)))
        _, out = self._command(_CC_QUOTE, [key], params, authorized=True, password=auth)
        attest = out.sized()
        scheme, hash_alg = out.u16(), out.u16()
        if (scheme, hash_alg) != (ALG_RSASSA, ALG_SHA256):
            raise TpmError("Unexpected signature scheme in quote")
        return attest, out.sized()

    def flush(self, handle: int) -> None:
        self._command(_CC_FLUSH_CONTEXT, params=struct.pack(">I", handle))
