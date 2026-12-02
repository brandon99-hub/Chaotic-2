"""
Test configuration.

Environment variables are set before any backend module is imported, so tests
never touch the database or secrets named in .env.
"""

import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="chaotic-tests-"))

os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["CHAOTIC_API_KEY"] = "test-api-key-0123456789-0123456789-abcdef"
os.environ["CHAOTIC_SITE_ORIGIN"] = "https://erp.example.test"
os.environ["CHAOTIC_DATA_DIR"] = str(_TMP / "data")

ROOT = Path(__file__).resolve().parents[2]
for folder in (ROOT / "backend", ROOT, ROOT / "agent"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
