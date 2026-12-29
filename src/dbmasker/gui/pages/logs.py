"""The application's own log. It holds no data values and no passwords."""

from __future__ import annotations

import re
from collections import deque

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QComboBox

from dbmasker.appdirs import sub_dir
from dbmasker.gui.common import AppState, Page, show_exception
from dbmasker.gui.components.basics import ToolButton, button
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col

LINES = 5000
_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ (\w+) ([\w.]+): (.*)$")
_LEVELS = {"ERROR": 0, "CRITICAL": 0, "WARNING": 1, "INFO": 2, "DEBUG": 3}


class LogsPage(Page):
    def __init__(self, state: AppState) -> None:
        super().__init__(state, tr("Application Logs"), tr("Errors are recorded with their type, code and place, without "
                                                           "driver messages that could quote data."))
        self.level = QComboBox()
        for title, value in ((tr("All levels"), 3), (tr("Warnings and errors"), 1), (tr("Errors"), 0)):
            self.level.addItem(title, value)
        self.level.currentIndexChanged.connect(lambda _: self.refresh())
        self.follow = ToolButton("activity", tr("Update automatically"), checkable=True)
        self.actions.addWidget(self.level)
        self.actions.addWidget(self.follow)
        self.actions.addWidget(button(tr("Refresh"), self.refresh, icon="refresh-cw"))
        self.actions.addWidget(button(tr("Open folder"), lambda: QDesktopServices.openUrl(
            QUrl.fromLocalFile(str(sub_dir("logs")))), icon="folder-open"))
        self.grid = DataGrid([
            Col(tr("Time"), lambda r: r[0], 150),
            Col(tr("Level"), lambda r: r[1], 100, tone=lambda r: ("fail", "warn", "low", "idle")[_LEVELS.get(r[1], 3)]),
            Col(tr("Source"), lambda r: r[2], 170), Col(tr("Message"), lambda r: r[3], 800),
        ], "logs", empty=("scroll-text", tr("The log is empty"), tr("Messages of this application appear here.")))
        self.layout_.addWidget(self.grid, 1)
        self.timer = QTimer(self)
        self.timer.setInterval(2000)
        self.timer.timeout.connect(lambda: self.isVisible() and self.follow.isChecked() and self.refresh())
        self.timer.start()

    def shown(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        path, rows = sub_dir("logs") / "dbmasker.log", []
        try:
            if path.exists():
                with path.open(encoding="utf-8", errors="replace") as handle:
                    for line in deque(handle, LINES):
                        found = _LINE.match(line.rstrip())
                        if found:
                            rows.append(found.groups())
        except OSError as exc:
            show_exception(self, tr("Open failed"), exc)
        most = self.level.currentData()
        self.grid.set_records([r for r in reversed(rows) if _LEVELS.get(r[1], 3) <= most])

    def search(self) -> None:
        self.grid.focus_search()
