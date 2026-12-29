"""Look at the first rows of a table. Values stay on the screen: they are never saved or logged."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from dbmasker.db import create_adapter
from dbmasker.db.base import PREVIEW_CHARS
from dbmasker.gui.common import AppState, Worker, button, make_table, set_row
from dbmasker.gui.i18n import tr
from dbmasker.models import Table

PREVIEW_LIMIT = 100


def _cell(value: object) -> str:
    if value is None:
        return "NULL"
    text = str(value)
    return text if len(text) < PREVIEW_CHARS else text + "…"


class TablePreviewDialog(QDialog):
    def __init__(self, parent: QWidget, state: AppState, table: Table) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Data preview: {x}", x=table.full_name))
        self.resize(1000, 560)
        layout = QVBoxLayout(self)
        self.status = QLabel(tr("Reading..."))
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.grid = make_table([f"{c.name}\n{c.data_type}" for c in table.columns])
        self.grid.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        layout.addWidget(self.status)
        layout.addWidget(self.grid, 1)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(button(tr("Close"), self.accept))
        layout.addLayout(row)
        config = state.config

        def task(_: Worker) -> list[tuple]:
            with create_adapter(config) as adapter:
                return adapter.preview_rows(table, PREVIEW_LIMIT)

        worker = Worker(task, state)  # owned by the application: the dialog may be closed first
        worker.succeeded.connect(self._show)
        worker.failed.connect(self._failed)
        state.start(worker)

    def _show(self, rows: list[tuple]) -> None:
        self.grid.setRowCount(len(rows))
        for index, values in enumerate(rows):
            set_row(self.grid, index, [_cell(v) for v in values])
        self.grid.resizeColumnsToContents()
        for column in range(self.grid.columnCount()):
            self.grid.setColumnWidth(column, min(self.grid.columnWidth(column), 320))
        what = tr("First {n} rows.", n=len(rows)) if rows else tr("The table is empty.")
        self.status.setText(what + " " + tr("These are the real values: they are not saved or logged."))

    def _failed(self, message: str) -> None:
        self.status.setText(tr("The table could not be read: {x}", x=message))
