"""The company logo: purple on light themes, white on dark ones."""

from __future__ import annotations

from PySide6.QtCore import QRectF, QSize
from PySide6.QtGui import QPainter
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QSizePolicy, QWidget

from dbmasker.gui.design.icons import FOLDER
from dbmasker.gui.design.tokens import theme


class BrandLogo(QWidget):
    HEIGHT = 34

    def __init__(self) -> None:
        super().__init__()
        self.setAccessibleName("Azercell")
        self.setToolTip("Azercell Telecom")
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.renderer = QSvgRenderer(self)
        theme.changed.connect(self._load)
        self._load()

    def _load(self) -> None:
        self.renderer.load(str(FOLDER.parent / "images" / f"azercell-{'dark' if theme.dark else 'light'}.svg"))
        self.update()

    def sizeHint(self) -> QSize:
        box = self.renderer.viewBoxF()
        return QSize(round(self.HEIGHT * box.width() / box.height()), self.HEIGHT)

    def paintEvent(self, event) -> None:
        self.renderer.render(QPainter(self), QRectF(self.rect()))
