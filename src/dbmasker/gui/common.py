"""Helpers shared by pages and dialogs."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QMessageBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dbmasker.errors import SafeError, safe_error
from dbmasker.gui.components.basics import button, label
from dbmasker.gui.design.tokens import SPACE
from dbmasker.gui.services.session import AppState
from dbmasker.gui.services.tasks import Worker

__all__ = ["AppState", "Page", "Worker", "ask", "button", "make_table", "page_layout", "set_row", "show_error",
           "show_exception"]


class Page(QWidget):
    """Title, one line of help, actions on the right, content below."""

    def __init__(self, state: AppState, title: str, hint: str = "") -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(SPACE * 2, SPACE + 4, SPACE * 2, SPACE + 4)
        self.layout_.setSpacing(SPACE + 2)
        head = QHBoxLayout()
        texts = QVBoxLayout()
        texts.setSpacing(1)
        texts.addWidget(label(title, "title"))
        if hint:
            texts.addWidget(label(hint, "hint", wrap=True))
        head.addLayout(texts, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(SPACE)
        head.addLayout(self.actions)
        self.layout_.addLayout(head)

    def shown(self) -> None:
        """Called whenever the page comes to the front."""

    def search(self) -> None:
        """Ctrl+F."""

    def export(self) -> None:
        """Ctrl+E."""


def page_layout(page: QWidget, title: str, hint: str) -> QVBoxLayout:
    page.setObjectName("page")
    layout = QVBoxLayout(page)
    layout.setContentsMargins(SPACE * 2, SPACE + 4, SPACE * 2, SPACE + 4)
    layout.setSpacing(SPACE + 2)
    layout.addWidget(label(title, "title"))
    layout.addWidget(label(hint, "hint", wrap=True))
    return layout


def make_table(headers: list[str], stretch: int = -1) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    header.setStretchLastSection(stretch < 0)
    if stretch >= 0:
        header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return table


def set_row(table: QTableWidget, row: int, values: list[Any]) -> None:
    for column, value in enumerate(values):
        item = QTableWidgetItem(str(value))
        item.setToolTip(str(value))
        table.setItem(row, column, item)


def show_error(parent: QWidget | None, title: str, message: str) -> None:
    box = QMessageBox(QMessageBox.Icon.Warning, title, message, QMessageBox.StandardButton.Ok, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)  # server messages must not be interpreted as markup
    box.exec()


def show_exception(parent: QWidget | None, title: str, exc: BaseException) -> None:
    show_error(parent, title, str(exc) if isinstance(exc, SafeError) else safe_error(exc))


def ask(parent: QWidget | None, title: str, question: str) -> bool:
    box = QMessageBox(QMessageBox.Icon.Question, title, question,
                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    return box.exec() == QMessageBox.StandardButton.Yes
