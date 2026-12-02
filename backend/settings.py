"""Required configuration. There are no default secrets."""

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Settings:
    api_key: str
    site_origin: str
    data_dir: Path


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
    return Settings(api_key, _origin(os.environ.get("CHAOTIC_SITE_ORIGIN", "")), data_dir)
