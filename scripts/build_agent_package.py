"""
Zip the agent into the Frappe app for download, with its SHA-256.

    python scripts/build_agent_package.py

Timestamps and line endings are fixed, so the checksum changes only when the
agent's code does.
"""

import hashlib
import io
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ("server.py", "tpm2.py", "install.ps1")
TARGET = ROOT / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext" / "public" / "agent"


def build() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in FILES:
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, (ROOT / "agent" / name).read_bytes().replace(b"\r\n", b"\n"))
    return buffer.getvalue()


def main():
    data = build()
    TARGET.mkdir(parents=True, exist_ok=True)
    (TARGET / "chaotic-agent.zip").write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (TARGET / "chaotic-agent.zip.sha256").write_text(f"{digest}  chaotic-agent.zip\n", newline="\n")
    print(f"chaotic-agent.zip  {len(data)} bytes  sha256 {digest}")


if __name__ == "__main__":
    main()
