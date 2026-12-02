"""Values repeated across the authority, the browser script and the package."""

import hashlib
import re
import sys
from pathlib import Path

import pytest

import protocol

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext"
SCRIPT = APP / "public" / "js" / "chaotic.js"

pytestmark = pytest.mark.skipif(not SCRIPT.exists(), reason="addon submodule not checked out")


def test_browser_constants_match_the_authority():
    source = SCRIPT.read_text(encoding="utf-8")
    assert re.search(r"SNARK_FIELD = (\d+)n", source).group(1) == str(protocol.SNARK_FIELD)
    assert int(re.search(r"MIN_ITERATIONS = (\d+)", source).group(1)) == protocol.KDF_ITERATIONS


def test_published_installer_matches_its_checksum():
    exe = APP / "public" / "agent" / "chaotic-agent-setup.exe"
    if not exe.exists():
        pytest.skip("installer not built (scripts/build_agent_exe.py)")
    listed = exe.with_name(exe.name + ".sha256").read_text().split()[0]
    assert listed == hashlib.sha256(exe.read_bytes()).hexdigest()
    assert exe.read_bytes()[:2] == b"MZ"


def test_page_offers_every_download_it_names():
    page = (APP / "www" / "chaotic-devices.html").read_text(encoding="utf-8")
    for name in re.findall(r'/assets/chaotic_erpnext/agent/([\w.-]+)"', page):
        assert (APP / "public" / "agent" / name).exists(), name


def test_published_agent_package_matches_the_source():
    sys.path.insert(0, str(ROOT / "scripts"))
    from build_agent_package import build

    published = APP / "public" / "agent" / "chaotic-agent.zip"
    assert published.read_bytes() == build(), "run scripts/build_agent_package.py"
    listed = published.with_name("chaotic-agent.zip.sha256").read_text().split()[0]
    assert listed == hashlib.sha256(published.read_bytes()).hexdigest()
