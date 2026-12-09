"""Values repeated across the authority, the browser script and the package."""

import hashlib
import json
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
    assert re.search(r'KDF_SCHEME = "([^"]+)"', source).group(1) == protocol.KDF_SCHEME


def test_pages_load_the_oprf_before_the_sign_in_script():
    """chaotic.js needs window.ChaoticOprf the moment a password is typed."""
    for page in ("login.html", "chaotic-devices.html"):
        text = (APP / "www" / page).read_text(encoding="utf-8")
        assert 0 < text.index("js/oprf.min.js") < text.index("js/chaotic.js"), page


def test_the_oprf_library_versions_are_pinned():
    """The bundle is checked against these exact versions (test_oprf.py)."""
    package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["devDependencies"]
    assert package["@noble/curves"] == "2.2.0"
    assert re.fullmatch(r"\d+\.\d+\.\d+", package["esbuild"])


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


def _asset_version():
    import importlib.util

    spec = importlib.util.spec_from_file_location("chaotic_utils", APP / "utils.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_asset_version_follows_file_content(tmp_path, monkeypatch):
    utils = _asset_version()
    monkeypatch.setattr(utils, "PUBLIC", tmp_path)
    utils._versions.clear()
    (tmp_path / "a.js").write_text("one")
    first = utils.asset_version("a.js")
    utils._versions.clear()
    (tmp_path / "a.js").write_text("two")
    assert utils.asset_version("a.js") != first
    assert utils.asset_version("../outside") == "0"        # stays inside public/
    assert utils.asset_version("missing.js") == "0"


def test_every_page_script_is_versioned_by_content():
    utils = _asset_version()
    pages = list((APP / "www").glob("chaotic-*.html")) + [APP / "www" / "login.html"]
    assert pages
    for page in pages:
        text = page.read_text(encoding="utf-8")
        for src in re.findall(r'<script src="/assets/chaotic_erpnext/([^"?]+)', text):
            assert f"?v={{{{ asset_version('{src}') }}}}" in text, f"{page.name}: {src}"
            assert utils.asset_version(src) not in ("0", ""), src


def test_hook_registers_the_template_helper():
    assert "chaotic_erpnext.utils.asset_version" in (APP / "hooks.py").read_text(encoding="utf-8")


def test_login_page_has_what_the_script_looks_up():
    page = (APP / "www" / "login.html").read_text(encoding="utf-8")
    for element in ("chaotic-login-form", "chaotic-email", "chaotic-password",
                    "chaotic-reveal-password", "chaotic-login-button", "chaotic-message"):
        assert f'id="{element}"' in page, element
    assert 'id="login_email"' in page            # Frappe-password fallback kept


def test_old_sign_in_address_redirects_to_login():
    assert not (APP / "www" / "chaotic-auth.html").exists()
    hooks = (APP / "hooks.py").read_text(encoding="utf-8")
    assert '"source": "/chaotic-auth", "target": "/login"' in hooks


def test_helper_is_a_plain_function_so_frappe_registers_it():
    """Frappe's jinja hook loader keeps only types.FunctionType objects."""
    from types import FunctionType

    assert isinstance(_asset_version().asset_version, FunctionType)


@pytest.mark.parametrize("page", ["login", "chaotic-devices"])
def test_pages_render_with_the_helper_registered_like_frappe(page):
    jinja2 = pytest.importorskip("jinja2")
    from jinja2.sandbox import SandboxedEnvironment

    utils = _asset_version()
    base = "{% block page_content %}{% endblock %}"
    environment = SandboxedEnvironment(
        loader=jinja2.DictLoader({"templates/web.html": base}),
        undefined=jinja2.StrictUndefined)
    environment.globals[utils.asset_version.__name__] = utils.asset_version
    source = (APP / "www" / f"{page}.html").read_text(encoding="utf-8")
    html = environment.from_string(source).render()
    assert f"chaotic.js?v={utils.asset_version('js/chaotic.js')}" in html
    assert "{{" not in html and "asset_version" not in html


def test_workspace_shortcuts_point_at_real_entries():
    # Frappe draws a shortcut block only if a row in "shortcuts" has the same
    # label; otherwise the workspace shows "The block can not be displayed correctly".
    app = ROOT / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext"
    for path in (app / "chaotic" / "workspace").glob("*/*.json"):
        workspace = json.loads(path.read_text(encoding="utf-8"))
        labels = {row["label"] for row in workspace.get("shortcuts", [])}
        for block in json.loads(workspace["content"]):
            if block["type"] == "shortcut":
                assert block["data"]["shortcut_name"] in labels, path.name
        for row in workspace.get("shortcuts", []):
            if row["type"] == "Page":
                folder = row["link_to"].replace("-", "_")
                assert (app / "chaotic" / "page" / folder / f"{folder}.json").exists(), row


def test_benchmark_page_calls_only_existing_methods():
    app = ROOT / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext"
    script = (app / "chaotic" / "page" / "chaotic_benchmarks" / "chaotic_benchmarks.js").read_text(encoding="utf-8")
    api = (app / "api.py").read_text(encoding="utf-8")
    for method in re.findall(r"chaotic_erpnext\.api\.(\w+)", script):
        assert f"def {method}(" in api, method
    # Same localStorage keys as the sign-in script that writes them.
    sign_in = (app / "public" / "js" / "chaotic.js").read_text(encoding="utf-8")
    for key in ("chaotic_timings", "chaotic_debug"):
        assert key in script and key in sign_in, key


def test_installer_and_agent_report_the_same_version():
    """Windows' Installed apps shows the installer's; the page reads the agent's."""
    sys.path.insert(0, str(ROOT / "agent"))
    import agent_install
    import server
    assert agent_install.VERSION == server.VERSION
