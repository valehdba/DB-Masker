"""Design tokens: the only place that holds colors, sizes and fonts."""

from __future__ import annotations

from dataclasses import dataclass, replace

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QGuiApplication


@dataclass(frozen=True)
class Colors:
    background: str
    sidebar: str
    panel: str
    surface: str
    border: str
    accent: str
    accent2: str
    text: str
    muted: str
    success: str
    warning: str
    critical: str
    info: str
    selection: str
    orange: str
    purple: str
    on_accent: str = "#FFFFFF"


DARK = Colors(
    background="#0B1120", sidebar="#0F172A", panel="#151F32", surface="#1E293B", border="#334155",
    accent="#3B82F6", accent2="#14B8A6", text="#F1F5F9", muted="#94A3B8", success="#22C55E", warning="#F59E0B",
    critical="#EF4444", info="#38BDF8", selection="#1E3A5F", orange="#FB923C", purple="#A78BFA")
LIGHT = Colors(
    background="#F4F7FB", sidebar="#FFFFFF", panel="#FFFFFF", surface="#F8FAFC", border="#DCE3EC",
    accent="#2563EB", accent2="#0F766E", text="#0F172A", muted="#475569", success="#15803D", warning="#B45309",
    critical="#DC2626", info="#0369A1", selection="#DBEAFE", orange="#C2410C", purple="#6D28D9")
CONTRAST = Colors(
    background="#000000", sidebar="#000000", panel="#000000", surface="#141414", border="#FFFFFF",
    accent="#FFD400", accent2="#00FFFF", text="#FFFFFF", muted="#E6E6E6", success="#00FF66", warning="#FFD400",
    critical="#FF6B6B", info="#66D9FF", selection="#1F3B73", orange="#FFA94D", purple="#D0B3FF", on_accent="#000000")

ACCENTS = {"Blue": "", "Teal": "#0D9488", "Indigo": "#4F46E5", "Green": "#15803D"}
UI_FONTS = ["Segoe UI Variable Text", "Segoe UI", "Helvetica Neue", "Noto Sans", "DejaVu Sans"]
MONO_FONTS = ["Cascadia Code", "Consolas", "Menlo", "DejaVu Sans Mono", "monospace"]
SPACE = 8
RADIUS = 8


@dataclass(frozen=True)
class Metrics:
    row: int
    control: int
    padding: int


COMFORTABLE = Metrics(row=34, control=36, padding=16)
COMPACT = Metrics(row=30, control=34, padding=10)

#: What a state is painted with: (color token, icon). Text always goes with them.
TONES = {
    "critical": ("critical", "octagon-alert"), "high": ("orange", "triangle-alert"),
    "medium": ("warning", "triangle-alert"), "low": ("info", "info"), "safe": ("success", "circle-check"),
    "unknown": ("muted", "circle-help"), "ok": ("success", "circle-check"), "warn": ("warning", "triangle-alert"),
    "fail": ("critical", "circle-x"), "run": ("accent", "loader"), "idle": ("muted", "circle-minus"),
    "uat": ("purple", "circle-dot"), "dev": ("accent", "circle-dot"),
}
_STATE_TONES = {
    "PASS": "ok", "OK": "ok", "DONE": "ok", "COMPLETED": "ok", "COMPLETE": "ok", "SAMPLED": "ok", "INSPECTED": "ok",
    "APPROVED": "ok", "READY": "ok", "IN PLAN": "ok", "READY FOR APPROVED USE": "ok", "TEST": "ok", "ENABLED": "ok",
    "WARNING": "warn", "INCOMPLETE": "warn", "PARTIALLY COMPLETED": "warn", "INTERRUPTED": "warn", "RETRYING": "warn",
    "LIMIT REACHED": "warn", "ROWS HIDDEN": "fail", "DENIED": "fail", "MISSING": "warn", "DRAFT": "warn",
    "MANUAL REVIEW REQUIRED": "warn", "VERIFICATION INCOMPLETE": "warn", "REVIEW": "warn", "STANDBY": "high",
    "BLOCK": "fail", "FAILED": "fail", "FAIL": "fail", "BLOCKED": "fail", "VERIFICATION FAILED": "fail",
    "RECOVERY REQUIRED": "fail", "PRODUCTION": "critical", "REJECTED": "idle", "RUNNING": "run", "VERIFYING": "run",
    "CANCELLING": "warn", "CANCELLED": "warn", "UAT": "uat", "DEVELOPMENT": "dev", "CRITICAL": "critical",
    "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "SAFE": "safe", "NOT SCANNED": "warn", "ERROR": "fail",
    "UNVERIFIED": "warn", "STRICT": "ok", "INFO": "low",
}


def tone_of(state: str) -> str:
    return _STATE_TONES.get(str(state).upper(), "idle" if state else "unknown")


class Theme(QObject):
    """The theme in use. Widgets that paint themselves repaint on ``changed``."""

    changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.mode = "system"  # system | light | dark | contrast
        self.colors = LIGHT
        self.metrics = COMFORTABLE
        self.font_size = 13

    @property
    def dark(self) -> bool:
        return self.colors.background == DARK.background or self.colors.background == CONTRAST.background

    def configure(self, mode: str, compact: bool, font_size: int, accent: str = "") -> None:
        self.mode = mode
        system_dark = QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
        colors = {"light": LIGHT, "dark": DARK, "contrast": CONTRAST}.get(mode, DARK if system_dark else LIGHT)
        if accent and mode != "contrast":
            colors = replace(colors, accent=accent)
        self.colors, self.metrics = colors, COMPACT if compact else COMFORTABLE
        self.font_size = min(18, max(11, font_size))

    def color(self, token: str) -> str:
        return getattr(self.colors, token)


theme = Theme()
