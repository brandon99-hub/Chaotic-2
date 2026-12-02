"""
Build the one-click Windows installer for your Frappe site.

    pip install pyinstaller
    python scripts/build_agent_exe.py --origin https://yoursite.frappe.cloud

The site address is built in, so the installer is specific to one site. The
result is copied into the Frappe app (public/agent/) with its SHA-256.
Unsigned programs make Windows SmartScreen show "Windows protected your PC";
removing that needs a code-signing certificate.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "agent"
TARGET = ROOT / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext" / "public" / "agent"
NAME = "chaotic-agent-setup"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--origin", required=True, help="e.g. https://yoursite.frappe.cloud")
    arguments = parser.parse_args()

    sys.path.insert(0, str(AGENT))
    from agent_install import clean_origin

    origin = clean_origin(arguments.origin)
    work = Path(tempfile.mkdtemp(prefix="chaotic-exe-"))
    site = work / "site.json"
    site.write_text(json.dumps({"origin": origin}))

    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--onefile", "--noconsole", "--clean",
         "--name", NAME, "--paths", str(AGENT),
         "--add-data", f"{site}{os.pathsep}.",
         "--distpath", str(work / "dist"), "--workpath", str(work / "build"),
         "--specpath", str(work), str(AGENT / "agent_main.py")],
        check=True,
    )

    TARGET.mkdir(parents=True, exist_ok=True)
    exe = TARGET / f"{NAME}.exe"
    shutil.copyfile(work / "dist" / f"{NAME}.exe", exe)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    (TARGET / f"{NAME}.exe.sha256").write_text(f"{digest}  {NAME}.exe\n", newline="\n")
    shutil.rmtree(work, ignore_errors=True)
    print(f"{exe}  {exe.stat().st_size:,} bytes  for {origin}\nsha256 {digest}")


if __name__ == "__main__":
    main()
