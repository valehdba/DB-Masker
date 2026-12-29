"""Preferences of this user, without anything secret."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, QSettings, Signal

DEFAULTS: dict[str, Any] = {
    "language": "system", "theme": "system", "compact": False, "font_size": 13, "accent": "Blue",
    "remember_layout": True, "start_page": "dashboard", "sample": 200, "scan_mode": "standard", "profile": "",
    "min_confidence": "Medium", "workers": 2, "batch_size": 2000, "split_rows": 500_000, "max_retries": 5,
    "connect_timeout": 10, "lock_timeout": 30, "strict_verify": True, "export_dir": "", "report_format": "html",
    "oracle_client_dir": "", "session_timeout": 0, "sidebar_collapsed": False,
}


class Preferences(QObject):
    changed = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        home = os.environ.get("DBMASKER_HOME")  # a separate data folder has separate preferences
        self.store = (QSettings(str(Path(home) / "settings.ini"), QSettings.Format.IniFormat) if home
                      else QSettings("IKTEX", "DBMasker"))

    def get(self, key: str) -> Any:
        default = DEFAULTS[key]
        value = self.store.value(f"prefs/{key}", default)
        if isinstance(default, bool):
            return value if isinstance(value, bool) else str(value).lower() == "true"
        try:
            return type(default)(value)
        except (TypeError, ValueError):
            return default

    def set(self, key: str, value: Any) -> None:
        if value != self.get(key):
            self.store.setValue(f"prefs/{key}", value)
            self.changed.emit(key)

    def recent(self, kind: str) -> list[str]:
        value = self.store.value(f"recent/{kind}", [])
        return [str(x) for x in value] if isinstance(value, list) else [str(value)] if value else []

    def remember(self, kind: str, value: str) -> None:
        self.store.setValue(f"recent/{kind}", [value, *(x for x in self.recent(kind) if x != value)][:10])

    def layout(self, name: str) -> Any:
        return self.store.value(f"layout/{name}") if self.get("remember_layout") else None

    def save_layout(self, name: str, state: Any) -> None:
        self.store.setValue(f"layout/{name}", state)

    def reset_layouts(self) -> None:
        self.store.remove("layout")


_preferences: Preferences | None = None


def preferences() -> Preferences:
    global _preferences
    if _preferences is None:
        _preferences = Preferences()
    return _preferences
