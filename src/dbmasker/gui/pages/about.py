"""Version, components, licenses and the checklist for a masked copy."""

from __future__ import annotations

import platform
from importlib import metadata

import PySide6
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPlainTextEdit, QTabWidget, QVBoxLayout

from dbmasker import __author__, __version__
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Panel, form_layout, label
from dbmasker.gui.design.icons import FOLDER, app_icon
from dbmasker.gui.i18n import tr

PACKAGES = ("oracledb", "psycopg", "pymssql", "PyMySQL", "cryptography", "keyring")


class AboutPage(Page):
    def __init__(self, state: AppState) -> None:
        super().__init__(state, tr("About"))
        panel = Panel()
        top = QHBoxLayout()
        picture = QLabel()
        picture.setPixmap(app_icon().pixmap(64, 64))
        top.addWidget(picture)
        names = QVBoxLayout()
        names.addStretch()
        names.addWidget(label(f"DB Masker {__version__}", "title"))
        names.addWidget(label(f"{tr('Author')}: {__author__}", "muted"))
        names.addStretch()
        top.addLayout(names, 1)
        panel.body.addLayout(top)
        panel.body.addWidget(label(tr("Finds sensitive data in Oracle, PostgreSQL, SQL Server and MySQL, and masks it in "
                                      "isolated copies."), "muted", wrap=True))
        tabs = QTabWidget()
        parts = Panel()
        form = form_layout()
        form.addRow("Python", label(platform.python_version()))
        form.addRow("Qt / PySide6", label(PySide6.__version__))
        for name in PACKAGES:
            try:
                form.addRow(name, label(metadata.version(name)))
            except metadata.PackageNotFoundError:
                form.addRow(name, label(tr("version unknown")))
        parts.body.addLayout(form)
        parts.body.addStretch()
        steps = Panel()
        for number, text in enumerate((
            tr("Mask an isolated copy, never production. Register the copy after checking its identity."),
            tr("Restrict access to the copy until masking is finished and verified."),
            tr("Scan, then review by hand: free text, documents and binary columns can hide data."),
            tr("To keep values equal in several databases, use one mapping profile in all of them."),
            tr("Turn off triggers, change capture, history and replication on the copy."),
            tr("Validate, preview, execute with strict verification, then scan again."),
            tr("Remove old row versions, undo, logs and old backups before sharing."),
            tr("Keep the reports as evidence."),
        ), 1):
            steps.body.addWidget(label(f"{number}.  {text}", wrap=True))
        steps.body.addStretch()
        licenses = QPlainTextEdit()
        licenses.setObjectName("code")
        licenses.setReadOnly(True)
        licenses.setPlainText("Icons: Lucide\n\n" + (FOLDER / "LICENSE-lucide.txt").read_text(encoding="utf-8")
                              + "\n\nQt for Python (PySide6) is used under the LGPL version 3.")
        tabs.addTab(steps, tr("Checklist"))
        tabs.addTab(parts, tr("Components"))
        tabs.addTab(licenses, tr("Licenses"))
        self.layout_.addWidget(panel)
        self.layout_.addWidget(tabs, 1)
