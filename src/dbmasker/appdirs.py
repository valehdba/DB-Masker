"""Per-user data locations (profiles, job state, logs)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any


def data_dir() -> Path:
    override = os.environ.get("DBMASKER_HOME")
    if override:
        base = Path(override)
    elif sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home())) / "DBMasker"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "DBMasker"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "dbmasker"
    base.mkdir(parents=True, exist_ok=True)
    return base


def sub_dir(name: str) -> Path:
    path = data_dir() / name
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and name in ("jobs", "logs"):
        path.chmod(0o700)
    return path


def write_json_atomic(path: Path, payload: Any) -> None:
    """Write JSON so that a crash never leaves a truncated file (owner-only permissions)."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
