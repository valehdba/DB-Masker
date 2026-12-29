"""Saved connections. Passwords are never written to the file."""

from __future__ import annotations

import json
from dataclasses import fields
from pathlib import Path

from dbmasker.appdirs import data_dir, write_json_atomic
from dbmasker.errors import InputError
from dbmasker.models import ENGINES, ConnectionConfig

_NAMES = {f.name for f in fields(ConnectionConfig)} - {"password"}
#: What the profile list shows besides the connection itself.
_EXTRA = ("folder", "favorite", "last_used", "environment")


def path() -> Path:
    return data_dir() / "profiles.json"


def _clean(data: dict) -> dict:
    kept = {k: v for k, v in data.items() if k in _NAMES or k in _EXTRA}
    if kept.get("engine") not in ENGINES:
        raise InputError("a connection has no known database engine")
    ConnectionConfig(**{k: v for k, v in kept.items() if k in _NAMES})
    return kept


def load() -> dict[str, dict]:
    try:
        data = json.loads(path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    found = {}
    for name, entry in data.items() if isinstance(data, dict) else ():
        try:
            found[str(name)] = _clean(entry)
        except (InputError, TypeError, ValueError, AttributeError):
            continue
    return found


def save(profiles: dict[str, dict]) -> None:
    write_json_atomic(path(), {name: _clean(entry) for name, entry in profiles.items()})


def config_of(entry: dict, password: str = "") -> ConnectionConfig:
    return ConnectionConfig(**{k: v for k, v in entry.items() if k in _NAMES}, password=password)


def export(target: str | Path) -> int:
    profiles = load()
    write_json_atomic(Path(target).absolute(), {"version": 1, "connections": profiles})
    return len(profiles)


def import_from(source: str | Path) -> int:
    """Adds connections; an existing name gets a number instead of being replaced."""
    try:
        data = json.loads(Path(source).read_text(encoding="utf-8-sig"))
        entries = {str(k): _clean(v) for k, v in data["connections"].items()}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise InputError("this is not a file with exported connections") from None
    profiles = load()
    for name, entry in entries.items():
        profiles[free_name(name, profiles)] = entry
    save(profiles)
    return len(entries)


def free_name(name: str, taken) -> str:
    number, found = 2, name
    while found in taken:
        found, number = f"{name} ({number})", number + 1
    return found
