"""Shared state, background worker and small widget helpers."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dbmasker.models import ConnectionConfig, MaskPlan, ServerInfo, Table

log = logging.getLogger("dbmasker.gui")


class AppState(QObject):
    connection_changed = Signal()
    plan_changed = Signal()
    tables_changed = Signal()
    busy_changed = Signal(bool)

    def __init__(self) -> None:
        super().__init__()
        self.config: ConnectionConfig | None = None
        self.info: ServerInfo | None = None
        self.plan = MaskPlan()
        self.tables: dict[tuple[str, str], Table] = {}
        self._workers: list[Worker] = []

    @property
    def busy(self) -> bool:
        return any(w.isRunning() for w in self._workers)

    def set_connection(self, config: ConnectionConfig, info: ServerInfo) -> None:
        changed_server = self.config is not None and self.config.label() != config.label()
        self.config, self.info = config, info
        if changed_server:
            self.tables, self.plan = {}, MaskPlan()
            self.tables_changed.emit()
            self.plan_changed.emit()
        self.connection_changed.emit()

    def start(self, worker: Worker) -> None:
        self._workers = [w for w in self._workers if w.isRunning()]
        self._workers.append(worker)
        worker.finished.connect(lambda: self.busy_changed.emit(self.busy))
        self.busy_changed.emit(True)
        worker.start()

    def shutdown(self) -> None:
        for worker in self._workers:
            worker.cancel.set()
        for worker in self._workers:
            worker.wait()


class Worker(QThread):
    """Runs ``fn(worker)`` off the UI thread; errors become a signal, never a crash."""

    succeeded = Signal(object)
    failed = Signal(str)
    progress = Signal(object)

    def __init__(self, fn: Callable[[Worker], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.fn = fn
        self.cancel = threading.Event()

    def run(self) -> None:
        try:
            result = self.fn(self)
        except BaseException as exc:
            log.error("background task failed: %s", type(exc).__name__, exc_info=True)
            self.failed.emit(str(exc) or type(exc).__name__)
        else:
            self.succeeded.emit(result)


def button(text: str, slot: Callable, style: str = "", tip: str = "") -> QPushButton:
    widget = QPushButton(text)
    widget.clicked.connect(lambda _=False: slot())
    if style:
        widget.setObjectName(style)
    if tip:
        widget.setToolTip(tip)
    return widget


def page_layout(page: QWidget, title: str, hint: str) -> QVBoxLayout:
    layout = QVBoxLayout(page)
    layout.setContentsMargins(20, 16, 20, 16)
    layout.setSpacing(10)
    heading = QLabel(title)
    heading.setObjectName("title")
    description = QLabel(hint)
    description.setObjectName("hint")
    description.setWordWrap(True)
    layout.addWidget(heading)
    layout.addWidget(description)
    return layout


def make_table(headers: list[str], stretch: int = -1) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.setEditTriggers(QAbstractItemView.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.Interactive)
    header.setStretchLastSection(stretch < 0)
    if stretch >= 0:
        header.setSectionResizeMode(stretch, QHeaderView.Stretch)
    return table


def set_row(table: QTableWidget, row: int, values: list[Any]) -> None:
    for column, value in enumerate(values):
        item = QTableWidgetItem(str(value))
        item.setToolTip(str(value))
        item.setTextAlignment(Qt.AlignVCenter | Qt.AlignLeft)
        table.setItem(row, column, item)


def show_error(parent: QWidget, title: str, message: str) -> None:
    box = QMessageBox(QMessageBox.Warning, title, message, QMessageBox.Ok, parent)
    box.setTextFormat(Qt.PlainText)  # server messages must not be interpreted as markup
    box.exec()
