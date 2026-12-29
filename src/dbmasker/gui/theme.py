"""Apply the design tokens to the application."""

from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

from dbmasker.gui.design import tokens
from dbmasker.gui.design.styles import style_sheet
from dbmasker.gui.design.tokens import theme


def apply_theme(app: QApplication, mode: str | bool = "system", compact: bool = False, font_size: int = 13,
                accent: str = "") -> None:
    if isinstance(mode, bool):
        mode = "dark" if mode else "light"
    theme.configure(mode, compact, font_size, accent)
    c = theme.colors
    app.setStyle("Fusion")
    font = QFont()
    installed = set(QFontDatabase.families())
    font.setFamilies([f for f in tokens.UI_FONTS if f in installed] or [app.font().family()])
    font.setPixelSize(theme.font_size)
    app.setFont(font)
    palette = QPalette()
    for role, color in (
        (QPalette.Window, c.background), (QPalette.WindowText, c.text), (QPalette.Base, c.panel),
        (QPalette.AlternateBase, c.surface), (QPalette.Text, c.text), (QPalette.Button, c.surface),
        (QPalette.ButtonText, c.text), (QPalette.Highlight, c.accent), (QPalette.HighlightedText, c.on_accent),
        (QPalette.PlaceholderText, c.muted), (QPalette.ToolTipBase, c.surface), (QPalette.ToolTipText, c.text),
        (QPalette.Link, c.accent), (QPalette.Mid, c.border), (QPalette.Dark, c.border),
    ):
        palette.setColor(role, QColor(color))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        palette.setColor(QPalette.Disabled, role, QColor(c.muted))
    app.setPalette(palette)
    app.setStyleSheet(style_sheet(theme))
    theme.changed.emit()
