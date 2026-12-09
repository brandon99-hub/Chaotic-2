"""
The OPRF that keeps password guesses from being prepared in advance.

Both halves are checked against the published test vectors of RFC 9497,
Appendix A.3.1 (suite P256-SHA256, mode OPRF), and against each other:
  * the authority's half, backend/oprf.py (pycryptodome for the curve), and
  * the browser's half, @noble/curves, as bundled into the Frappe app.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import oprf

ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / "scripts" / "oprf" / "client.mjs"
BUNDLE = ROOT / "frappe_addons" / "chaotic_erpnext" / "chaotic_erpnext" / "public" / "js" / "oprf.min.js"
NOBLE = ROOT / "node_modules" / "@noble" / "curves"

# RFC 9497 A.3.1
SEED = bytes.fromhex("a3" * 32)
KEY_INFO = bytes.fromhex("74657374206b6579")
SECRET_KEY = 0x159749D750713AFE245D2D39CCFAAE8381C53CE92D098A9375EE70739C7AC0BF
BLIND = "3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364"
VECTORS = [
    {"input": "00",
     "blinded": "03723a1e5c09b8b9c18d1dcbca29e8007e95f14f4732d9346d490ffc195110368d",
     "evaluated": "030de02ffec47a1fd53efcdd1c6faf5bdc270912b8749e783c7ca75bb412958832",
     "output": "a0b34de5fa4c5b6da07e72af73cc507cceeb48981b97b7285fc375345fe495dd"},
    {"input": "5a" * 17,
     "blinded": "03cc1df781f1c2240a64d1c297b3f3d16262ef5d4cf102734882675c26231b0838",
     "evaluated": "03a0395fe3828f2476ffcd1f4fe540e5a8489322d398be3c4e5a869db7fcb7c52c",
     "output": "c748ca6dd327f0ce85f4ae3a8cd6d4d5390bbb804c9e12dcf94f853fece3dcce"},
]

needs_node = pytest.mark.skipif(not (shutil.which("node") and NOBLE.exists()),
                                reason="needs node and `npm ci` in the repository root")


# --- the authority's half --------------------------------------------------------

def test_key_derivation_matches_the_rfc():
    assert oprf.derive_key(SEED, KEY_INFO) == SECRET_KEY


@pytest.mark.parametrize("vector", VECTORS)
def test_evaluation_matches_the_rfc(vector):
    assert oprf.blind_evaluate(SECRET_KEY, bytes.fromhex(vector["blinded"])).hex() == vector["evaluated"]


@pytest.mark.parametrize("bad", [
    b"", bytes(33), b"\x04" + bytes(32), b"\x02" + b"\xff" * 32,
    bytes.fromhex(VECTORS[0]["blinded"])[:-1],
])
def test_evaluation_refuses_what_is_not_a_point(bad):
    with pytest.raises(oprf.OprfError):
        oprf.blind_evaluate(SECRET_KEY, bad)


def test_every_user_has_their_own_key():
    assert oprf.user_key(SEED, "a@b.test") != oprf.user_key(SEED, "c@d.test")
    assert oprf.user_key(SEED, "a@b.test") == oprf.user_key(SEED, "a@b.test")
    assert oprf.user_key(SEED, "a@b.test") != oprf.user_key(bytes(32), "a@b.test")


# --- the browser's half ----------------------------------------------------------

def node(request):
    """scripts/oprf/client.mjs: the same library calls the page makes."""
    done = subprocess.run(["node", str(CLIENT)], input=json.dumps(request), capture_output=True,
                          text=True, cwd=ROOT, timeout=60, check=True)
    return json.loads(done.stdout)


def fixed_blind():
    """noble draws 48 random bytes and maps them to (value mod (n - 1)) + 1."""
    return format(int(BLIND, 16) - 1, "096x")


@needs_node
@pytest.mark.parametrize("vector", VECTORS)
def test_browser_library_matches_the_rfc(vector):
    made = node({"blind": vector["input"], "rng": fixed_blind()})
    assert made == {"blind": BLIND, "blinded": vector["blinded"]}
    done = node({"finalize": vector["input"], "blind": BLIND, "evaluated": vector["evaluated"]})
    assert done["output"] == vector["output"]


@needs_node
def test_browser_and_authority_agree_and_the_blind_hides_the_password():
    """Two sign-ins with the same password: different messages, same result."""
    password = "correct horse battery staple".encode().hex()
    key = oprf.user_key(SEED, "a@b.test")
    outputs, sent = [], []
    for _ in range(2):
        made = node({"blind": password})
        evaluated = oprf.blind_evaluate(key, bytes.fromhex(made["blinded"])).hex()
        outputs.append(node({"finalize": password, "blind": made["blind"], "evaluated": evaluated}))
        sent.append(made["blinded"])
    assert sent[0] != sent[1]
    assert outputs[0] == outputs[1]
    # Another user's key, or another password, gives something else.
    made = node({"blind": password})
    other = oprf.blind_evaluate(oprf.user_key(SEED, "c@d.test"), bytes.fromhex(made["blinded"])).hex()
    assert node({"finalize": password, "blind": made["blind"], "evaluated": other}) != outputs[0]


@needs_node
def test_the_bundled_page_script_matches_the_rfc():
    """The file the browser loads, run as the browser runs it (it sets window.ChaoticOprf)."""
    vector = VECTORS[0]
    script = f"""
        const window = globalThis.window = {{}};
        require({json.dumps(str(BUNDLE))});
        const o = window.ChaoticOprf;
        const bytes = (h) => Uint8Array.from(Buffer.from(h, "hex"));
        const made = o.blind(bytes("{vector['input']}"));
        const out = o.finalize(bytes("{vector['input']}"), bytes("{BLIND}"), bytes("{vector['evaluated']}"));
        console.log(JSON.stringify({{suite: o.suite, frozen: Object.isFrozen(o),
            blinded: made.blinded.length, output: Buffer.from(out).toString("hex")}}));
    """
    done = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, check=True)
    assert json.loads(done.stdout) == {"suite": "P256-SHA256", "frozen": True, "blinded": 33,
                                       "output": vector["output"]}


@needs_node
def test_the_bundle_is_built_from_the_pinned_library():
    """Fails if someone changes the entry file or library without rebuilding."""
    built = subprocess.run(
        [shutil.which("npx") or "npx", "--no-install", "esbuild", "scripts/oprf/browser_entry.mjs", "--bundle", "--minify",
         "--format=iife", "--target=es2020", "--legal-comments=inline"],
        capture_output=True, cwd=ROOT, timeout=120,
    )
    if built.returncode:
        pytest.skip("esbuild not available: " + built.stderr.decode(errors="replace")[:200])
    assert built.stdout.replace(b"\r\n", b"\n") == BUNDLE.read_bytes().replace(b"\r\n", b"\n")
