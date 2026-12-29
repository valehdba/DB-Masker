"""Bundled SVG icons (Lucide, ISC license), drawn in the colors of the theme."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from dbmasker.gui.design.tokens import theme

FOLDER = Path(__file__).resolve().parent.parent / "resources" / "icons"


@lru_cache(maxsize=256)
def _source(name: str) -> str:
    return (FOLDER / f"{name}.svg").read_text(encoding="utf-8")


@lru_cache(maxsize=2048)
def _render(name: str, color: str, size: int) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(_source(name).replace("currentColor", color).encode())).render(
        painter, QRectF(0, 0, size, size))
    painter.end()
    return pixmap


def pixmap(name: str, token: str = "text", size: int = 18, ratio: float = 1.0) -> QPixmap:
    found = QPixmap(_render(name, token if token.startswith("#") else theme.color(token), round(size * ratio)))
    found.setDevicePixelRatio(ratio)
    return found


def icon(name: str, token: str = "text") -> QIcon:
    """Sharp at every display scaling."""
    found = QIcon()
    color = token if token.startswith("#") else theme.color(token)
    for size in (16, 20, 24, 32, 40, 48, 64):
        found.addPixmap(_render(name, color, size))
        found.addPixmap(_render(name, theme.color("muted"), size), QIcon.Mode.Disabled)
    return found


@lru_cache(maxsize=1)
def app_icon() -> QIcon:
    found = QIcon()
    source = (FOLDER.parent / "images" / "app.svg").read_bytes()
    for size in (16, 24, 32, 48, 64, 128, 256):
        image = QPixmap(size, size)
        image.fill(Qt.GlobalColor.transparent)
        painter = QPainter(image)
        QSvgRenderer(QByteArray(source)).render(painter, QRectF(0, 0, size, size))
        painter.end()
        found.addPixmap(image)
    return found
