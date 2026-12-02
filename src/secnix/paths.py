import os
from pathlib import Path


def data_dir() -> Path:
    if override := os.environ.get("SECNIX_HOME"):
        return Path(override)
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "secnix"


def db_path() -> Path:
    return data_dir() / "secnix.db"


def keys_dir() -> Path:
    return data_dir() / "keys"
