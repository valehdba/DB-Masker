"""Light and dark style sheets on top of the Fusion style."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

_LIGHT = dict(bg="#f5f7fa", card="#ffffff", text="#1c2733", muted="#5f6b7a", border="#d5dbe3",
              accent="#1f6feb", accent_text="#ffffff", nav="#1c2733", nav_text="#dbe4ee", alt="#f0f3f7")
_DARK = dict(bg="#161b22", card="#1f252e", text="#e6edf3", muted="#9aa7b4", border="#343d48",
             accent="#3b82f6", accent_text="#ffffff", nav="#0d1117", nav_text="#c9d5e1", alt="#252c36")

_QSS = """
QWidget {{ font-size: 13px; }}
QMainWindow, QStackedWidget, QDialog {{ background: {bg}; }}
QListWidget#nav {{ background: {nav}; color: {nav_text}; border: none; font-size: 14px; outline: 0; }}
QListWidget#nav::item {{ padding: 14px 16px; }}
QListWidget#nav::item:selected {{ background: {accent}; color: {accent_text}; }}
QLabel#title {{ font-size: 20px; font-weight: 600; }}
QLabel#hint {{ color: {muted}; }}
QGroupBox {{ background: {card}; border: 1px solid {border}; border-radius: 8px; margin-top: 14px; padding: 10px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 4px; }}
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextBrowser, QTableView, QTableWidget, QListWidget {{
    background: {card}; color: {text}; border: 1px solid {border}; border-radius: 5px; }}
QLineEdit, QComboBox, QSpinBox {{ padding: 4px 6px; min-height: 20px; }}
QPushButton {{ padding: 6px 16px; border: 1px solid {border}; border-radius: 5px; background: {card}; color: {text}; }}
QPushButton:hover {{ border-color: {accent}; }}
QPushButton:disabled {{ color: {muted}; }}
QPushButton#primary {{ background: {accent}; color: {accent_text}; border-color: {accent}; font-weight: 600; }}
QPushButton#primary:disabled {{ background: {border}; border-color: {border}; }}
QPushButton#danger {{ background: #b42318; color: white; border-color: #b42318; font-weight: 600; }}
QPushButton#danger:disabled {{ background: {border}; border-color: {border}; }}
QHeaderView::section {{ background: {alt}; color: {text}; padding: 6px; border: none; border-bottom: 1px solid {border}; }}
QTableView {{ alternate-background-color: {alt}; gridline-color: {border}; }}
QProgressBar {{ border: 1px solid {border}; border-radius: 5px; text-align: center; background: {card}; }}
QProgressBar::chunk {{ background: {accent}; border-radius: 4px; }}
"""


def apply_theme(app: QApplication, dark: bool) -> None:
    colors = _DARK if dark else _LIGHT
    app.setStyle("Fusion")
    palette = QPalette()
    for role, key in (
        (QPalette.Window, "bg"), (QPalette.WindowText, "text"), (QPalette.Base, "card"),
        (QPalette.AlternateBase, "alt"), (QPalette.Text, "text"), (QPalette.Button, "card"),
        (QPalette.ButtonText, "text"), (QPalette.Highlight, "accent"),
        (QPalette.HighlightedText, "accent_text"), (QPalette.PlaceholderText, "muted"),
        (QPalette.ToolTipBase, "card"), (QPalette.ToolTipText, "text"),
    ):
        palette.setColor(role, QColor(colors[key]))
    app.setPalette(palette)
    app.setStyleSheet(_QSS.format(**colors))
