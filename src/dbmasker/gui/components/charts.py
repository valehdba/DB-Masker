"""Flat charts painted from real numbers. Without numbers they say so."""

from __future__ import annotations

from collections import deque

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QSizePolicy, QToolTip, QWidget

from dbmasker.gui.design.tokens import theme
from dbmasker.gui.i18n import tr


class _Chart(QWidget):
    def __init__(self, height: int = 170) -> None:
        super().__init__()
        self.setMinimumHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.empty_text = tr("No data yet")
        theme.changed.connect(self.update)

    def _begin(self) -> QPainter:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(self.font())
        return painter

    def _nothing(self, painter: QPainter) -> None:
        painter.setPen(QColor(theme.color("muted")))
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.empty_text)


class BarChart(_Chart):
    """Horizontal bars: ``(label, value, color token)``, largest first."""

    picked = Signal(str)

    def __init__(self, limit: int = 7) -> None:
        super().__init__()
        self.limit, self.items, self.keys = limit, [], []
        self.setMouseTracking(True)

    def set(self, items: list[tuple[str, float, str]], keys: list[str] | None = None) -> None:
        self.items = items[:self.limit]
        self.keys = (keys or [i[0] for i in items])[:self.limit]
        self.setAccessibleDescription(", ".join(f"{t}: {v:g}" for t, v, _ in items[:self.limit]))
        self.update()

    def _row(self, y: float) -> int:
        height = min(30.0, self.height() / max(1, len(self.items)))
        index = int(y // height)
        return index if 0 <= index < len(self.items) else -1

    def mouseReleaseEvent(self, event) -> None:
        index = self._row(event.position().y())
        if index >= 0:
            self.picked.emit(self.keys[index])

    def mouseMoveEvent(self, event) -> None:
        index = self._row(event.position().y())
        if index >= 0:
            QToolTip.showText(event.globalPosition().toPoint(), f"{self.items[index][0]}: {self.items[index][1]:,g}")

    def paintEvent(self, _event) -> None:
        painter = self._begin()
        if not self.items:
            return self._nothing(painter)
        metrics = painter.fontMetrics()
        height = min(30.0, self.height() / len(self.items))
        left = min(self.width() * 0.42, max(metrics.horizontalAdvance(t) for t, _, _ in self.items) + 12)
        right = max(metrics.horizontalAdvance(f"{v:,g}") for _, v, _ in self.items) + 10
        top_value = max(v for _, v, _ in self.items) or 1
        space = max(10.0, self.width() - left - right)
        for index, (text, value, token) in enumerate(self.items):
            y = index * height
            painter.setPen(QColor(theme.color("text")))
            painter.drawText(QRectF(0, y, left - 8, height), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                             metrics.elidedText(text, Qt.TextElideMode.ElideRight, int(left - 8)))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.color("surface")))
            painter.drawRoundedRect(QRectF(left, y + height / 2 - 5, space, 10), 3, 3)
            painter.setBrush(QColor(theme.color(token)))
            painter.drawRoundedRect(QRectF(left, y + height / 2 - 5, max(3.0, space * value / top_value), 10), 3, 3)
            painter.setPen(QColor(theme.color("muted")))
            painter.drawText(QRectF(left + space, y, right, height),
                             Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, f"{value:,g}")


class ShareChart(_Chart):
    """One bar divided into parts, with a legend that names every part."""

    def __init__(self) -> None:
        super().__init__(110)
        self.items: list[tuple[str, float, str]] = []

    def set(self, items: list[tuple[str, float, str]]) -> None:
        self.items = [i for i in items if i[1]]
        self.setAccessibleDescription(", ".join(f"{t}: {v:g}" for t, v, _ in self.items))
        self.update()

    def paintEvent(self, _event) -> None:
        painter = self._begin()
        total = sum(v for _, v, _ in self.items)
        if not total:
            return self._nothing(painter)
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(0, 6, self.width(), 18), 4, 4)
        painter.save()
        painter.setClipPath(clip)
        painter.setPen(Qt.PenStyle.NoPen)
        x = 0.0
        for _, value, token in self.items:
            width = self.width() * value / total
            painter.setBrush(QColor(theme.color(token)))
            painter.drawRect(QRectF(x, 6, max(1.0, width - 1), 18))
            x += width
        painter.restore()
        metrics, x, y = painter.fontMetrics(), 0.0, 36.0
        for text, value, token in self.items:
            line = f"{text}  {value:,g} ({value / total:.0%})"
            width = metrics.horizontalAdvance(line) + 34
            if x and x + width > self.width():
                x, y = 0.0, y + 22
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.color(token)))
            painter.drawRoundedRect(QRectF(x, y + 4, 10, 10), 2, 2)
            painter.setPen(QColor(theme.color("text")))
            painter.drawText(QPointF(x + 16, y + 14), line)
            x += width


class LineChart(_Chart):
    """The newest values of one measurement."""

    def __init__(self, unit: str = "", size: int = 240) -> None:
        super().__init__(130)
        self.unit, self.values = unit, deque(maxlen=size)

    def clear(self) -> None:
        self.values.clear()
        self.update()

    def add(self, value: float) -> None:
        self.values.append(max(0.0, value))
        self.update()

    def set(self, values: list[float]) -> None:
        self.values.clear()
        self.values.extend(values)
        self.update()

    def paintEvent(self, _event) -> None:
        painter = self._begin()
        if len(self.values) < 2:
            return self._nothing(painter)
        top = max(self.values) or 1
        area = QRectF(4, 20, self.width() - 8, self.height() - 28)
        painter.setPen(QPen(QColor(theme.color("border")), 1, Qt.PenStyle.DotLine))
        for part in (0.0, 0.5, 1.0):
            y = area.bottom() - area.height() * part
            painter.drawLine(QPointF(area.left(), y), QPointF(area.right(), y))
        step = area.width() / (len(self.values) - 1)
        points = [QPointF(area.left() + i * step, area.bottom() - area.height() * v / top)
                  for i, v in enumerate(self.values)]
        path = QPainterPath(points[0])
        for point in points[1:]:
            path.lineTo(point)
        filled = QPainterPath(path)
        filled.lineTo(points[-1].x(), area.bottom())
        filled.lineTo(points[0].x(), area.bottom())
        shade = QColor(theme.color("accent"))
        shade.setAlpha(40)
        painter.fillPath(filled, shade)
        painter.setPen(QPen(QColor(theme.color("accent")), 2))
        painter.drawPath(path)
        painter.setPen(QColor(theme.color("muted")))
        painter.drawText(QPointF(4, 13), tr("max {value} {unit}", value=f"{top:,.0f}", unit=self.unit))
        last = f"{self.values[-1]:,.0f} {self.unit}"
        painter.drawText(QPointF(self.width() - painter.fontMetrics().horizontalAdvance(last) - 4, 13), last)
