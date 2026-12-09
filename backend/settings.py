"""Required configuration. There are no default secrets."""

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Settings:
    api_key: str
    site_origin: str
    data_dir: Path
    oprf_seed: bytes        # 32 bytes; every user's OPRF key is derived from it


def _oprf_seed(data_dir: Path) -> bytes:
    """
    CHAOTIC_OPRF_SEED (64 hex characters) if set, otherwise data_dir/oprf_seed,
    created on first start. Losing it means every user has to set up again;
    anyone who has it can test password guesses offline, as with the database.
    """
    value = os.environ.get("CHAOTIC_OPRF_SEED", "").strip()
    if not value:
        path = data_dir / "oprf_seed"
        if not path.exists():
            try:
                handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass                      # another worker created it first
            else:
                with os.fdopen(handle, "w") as file:
                    file.write(secrets.token_hex(32))
        value = path.read_text().strip()
    try:
        seed = bytes.fromhex(value)
    except ValueError:
        seed = b""
    if len(seed) != 32:
        raise RuntimeError("CHAOTIC_OPRF_SEED (or data/oprf_seed) must be 64 hex characters.")
    return seed


def _origin(value: str) -> str:
    parts = urlsplit(value.strip())
    host = parts.hostname or ""
    local = host in ("localhost", "127.0.0.1") or host.endswith(".localhost")
    if not host or (parts.scheme != "https" and not (parts.scheme == "http" and local)):
        raise RuntimeError(
            "CHAOTIC_SITE_ORIGIN must be the Frappe site's https:// address "
            "(http:// is allowed for localhost only)."
        )
    return f"{parts.scheme}://{parts.netloc.lower()}"


def load_settings() -> Settings:
    api_key = os.environ.get("CHAOTIC_API_KEY", "")
    if len(api_key) < 32:
        raise RuntimeError(
            "Set CHAOTIC_API_KEY to a random value of at least 32 characters, for example "
            "the output of: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    data_dir = Path(os.environ.get("CHAOTIC_DATA_DIR") or PROJECT_ROOT / "data")
    data_dir.mkdir(parents=True, exist_ok=True)
    return Settings(api_key, _origin(os.environ.get("CHAOTIC_SITE_ORIGIN", "")), data_dir,
                    _oprf_seed(data_dir))
