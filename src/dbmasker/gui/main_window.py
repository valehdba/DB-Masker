"""Main window: a four step workflow on the left, one page per step."""

from __future__ import annotations

from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QAction, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QWidget,
)

from dbmasker import __version__
from dbmasker.gui.common import AppState
from dbmasker.gui.pages.connect import ConnectPage
from dbmasker.gui.pages.lists import ListsPage
from dbmasker.gui.pages.plan import PlanPage
from dbmasker.gui.pages.run import RunPage
from dbmasker.gui.pages.scan import ScanPage
from dbmasker.gui.theme import apply_theme


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"DB Masker {__version__}")
        self.resize(1200, 800)
        self.settings = QSettings("IKTEX", "DBMasker")
        self.state = AppState()

        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(190)
        self.stack = QStackedWidget()
        self.connect_page = ConnectPage(self.state)
        self.scan_page = ScanPage(self.state, lambda: self.go(2))
        self.plan_page = PlanPage(self.state, lambda: self.go(3))
        self.run_page = RunPage(self.state)
        self.lists_page = ListsPage()
        for index, (title, page) in enumerate((
            ("1  Connect", self.connect_page), ("2  Scan", self.scan_page), ("3  Plan", self.plan_page),
            ("4  Run", self.run_page), ("Sample lists", self.lists_page),
        )):
            self.nav.addItem(title)
            self.stack.addWidget(page)
            shortcut = QShortcut(QKeySequence(f"Ctrl+{index + 1}"), self)
            shortcut.activated.connect(lambda i=index: self.go(i))
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        QShortcut(QKeySequence("F5"), self).activated.connect(lambda: (self.go(1), self.scan_page.start_scan()))

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.nav)
        layout.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.badge = QLabel("Not connected")
        self.statusBar().addWidget(self.badge)
        self.state.connection_changed.connect(self._update_badge)
        self.state.tables_changed.connect(self.scan_page.clear)

        self.dark_action = QAction("Dark theme", self, checkable=True)
        self.dark_action.setChecked(self.settings.value("dark", False, type=bool))
        self.dark_action.toggled.connect(self._set_theme)
        self.menuBar().addMenu("View").addAction(self.dark_action)
        help_action = QAction("Data masking checklist", self)
        help_action.triggered.connect(lambda _=False: self._checklist())
        self.menuBar().addMenu("Help").addAction(help_action)
        apply_theme(QApplication.instance(), self.dark_action.isChecked())
        self.nav.setCurrentRow(0)

    def go(self, index: int) -> None:
        self.nav.setCurrentRow(index)

    def _set_theme(self, dark: bool) -> None:
        self.settings.setValue("dark", dark)
        apply_theme(QApplication.instance(), dark)

    def _update_badge(self) -> None:
        config, info = self.state.config, self.state.info
        warning = "  ⚠ privileged" if info.is_superuser else ""
        self.badge.setText(f"● {config.label()}  [{info.privilege_label}]{warning}")
        self.badge.setStyleSheet(f"color: {'#dc6803' if info.is_superuser else '#079455'}; font-weight: 600;")
        self.run_page.refresh_jobs()

    def _checklist(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("Data masking checklist")
        box.setTextFormat(Qt.MarkdownText)
        box.setText(
            "1. Mask a **restored copy**, never production.\n"
            "2. Restrict access to the copy until masking is finished and verified.\n"
            "3. Scan, then **review by hand**: free text, JSON and BLOB columns can hide data.\n"
            "4. Keep unique and foreign keys consistent; use the same passphrase across databases.\n"
            "5. Disable triggers, CDC, temporal history and replication on the copy.\n"
            "6. Preview, execute, then **scan again** to verify.\n"
            "7. Remove old row versions, undo, WAL or log, and old backups before sharing.\n"
            "8. Keep the run report as audit evidence (GDPR, PCI DSS, local personal data law)."
        )
        box.exec()

    def closeEvent(self, event) -> None:
        if self.state.busy:
            answer = QMessageBox.question(
                self, "Task running",
                "A task is running. Stop after the current batch and close? A masking job can be resumed later.",
            )
            if answer != QMessageBox.Yes:
                event.ignore()
                return
            self.setEnabled(False)
            QApplication.processEvents()
        self.state.shutdown()
        event.accept()
