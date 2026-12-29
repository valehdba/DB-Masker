"""Reports in several formats, with a preview."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QComboBox, QFileDialog, QListWidget, QTextBrowser

from dbmasker import reports
from dbmasker.engine import history
from dbmasker.gui.common import AppState, Page, show_exception
from dbmasker.gui.components.basics import Panel, button, form_layout, label, splitter
from dbmasker.gui.design.tokens import theme
from dbmasker.gui.i18n import tr
from dbmasker.gui.services.pdf import write_pdf
from dbmasker.gui.services.preferences import preferences

FORMATS = {"html": "HTML", "pdf": "PDF", "xlsx": "Excel", "csv": "CSV", "json": "JSON"}
PREVIEW_ROWS = 200


class ReportsPage(Page):
    def __init__(self, state: AppState, connections) -> None:
        super().__init__(state, tr("Reports"), tr("Names, counts and decisions only: reports never contain values from the "
                                                  "database, passwords or keys."))
        self.connections = connections  # the page that holds the last diagnosis
        self.format = QComboBox()
        for key, title in FORMATS.items():
            self.format.addItem(title, key)
        self.format.setCurrentIndex(max(0, self.format.findData(preferences().get("report_format"))))
        self.actions.addWidget(self.format)
        self.actions.addWidget(button(tr("Export report..."), self.export, "primary", icon="download"))
        left = Panel(tr("Report"))
        self.list = QListWidget()
        for key, (title, _) in reports.KINDS.items():
            self.list.addItem(tr(title))
            self.list.item(self.list.count() - 1).setData(256, key)
        self.list.currentRowChanged.connect(lambda _: self._preview())
        left.body.addWidget(self.list, 1)
        form = form_layout()
        self.scan, self.job = QComboBox(), QComboBox()
        for box in (self.scan, self.job):
            box.currentIndexChanged.connect(lambda _: self._preview())
        form.addRow(tr("Scan"), self.scan)
        form.addRow(tr("Job"), self.job)
        left.body.addLayout(form)
        right = Panel(tr("Preview"))
        self.view = QTextBrowser()
        self.view.setOpenLinks(False)
        right.body.addWidget(self.view, 1)
        self.note = label("", "small")
        right.body.addWidget(self.note)
        self.layout_.addWidget(splitter(left, right, sizes=(300, 860), name="reports"), 1)
        state.history_changed.connect(self._changed)
        self.scans, self.jobs = [], []
        self.list.setCurrentRow(0)
        theme.changed.connect(self._preview)

    def _changed(self) -> None:
        if self.isVisible():
            self.shown()

    def shown(self) -> None:
        self.scans, self.jobs = history.entries("scan", 50), history.entries("job", 50)
        for box, entries, text in (
            (self.scan, self.scans, lambda s: f"{s['started'].replace('T', ' ')}  {s['source']}  ({tr(s['status'])})"),
            (self.job, self.jobs, lambda j: f"{j['job_id']}  ({tr(j['status'])})"),
        ):
            index = max(0, box.currentIndex())
            box.blockSignals(True)
            box.clear()
            box.addItems([text(e) for e in entries])
            box.setCurrentIndex(min(index, len(entries) - 1))
            box.blockSignals(False)
        self._preview()

    def open_kind(self, kind: str) -> None:
        self.shown()
        self.list.setCurrentRow(list(reports.KINDS).index(kind))

    def facts(self) -> reports.Facts:
        state = self.state
        scan = self.scans[self.scan.currentIndex()] if self.scans and self.scan.currentIndex() >= 0 else {}
        job = self.jobs[self.job.currentIndex()] if self.jobs and self.job.currentIndex() >= 0 else {}
        last = self.connections.last if self.connections is not None else None
        return reports.Facts(state.config.label() if state.config else scan.get("source", ""), scan, job,
                             state.plan, state.details, [(s.name, s.status, s.detail) for s in last.steps] if last else [])

    def report(self) -> reports.Report | None:
        item = self.list.currentItem()
        return reports.build(item.data(256), self.facts()) if item else None

    def _preview(self) -> None:
        found = self.report()
        if found is None:
            return
        cut = any(len(s.rows) > PREVIEW_ROWS for s in found.sections)
        for s in found.sections:
            s.rows = s.rows[:PREVIEW_ROWS]
        self.view.setHtml(reports.to_html(found).replace("color:#0F172A", "").replace(
            "th{background:#F1F5F9}", "").replace('border="1"', f'border="1" bordercolor="{theme.colors.border}"'))
        self.note.setText(tr("The preview shows the first {n} rows of each table.", n=PREVIEW_ROWS) if cut else "")

    def export(self) -> None:
        found, kind = self.report(), self.format.currentData()
        if found is None:
            return
        name = found.title.lower().replace(" ", "-")
        folder = preferences().get("export_dir")
        path, _ = QFileDialog.getSaveFileName(self, tr("Export report"), str(Path(folder) / f"{name}.{kind}"),
                                              f"{FORMATS[kind]} (*.{kind})")
        if path:
            path = path if path.lower().endswith(f".{kind}") else f"{path}.{kind}"
            try:
                self.write(found, path)
            except OSError as exc:
                show_exception(self, tr("Export failed"), exc)
                return
            self.state.notify(tr("Exported to {x}", x=path), "ok")
            if kind in ("html", "pdf"):
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    @staticmethod
    def write(found: reports.Report, path: str) -> None:
        if path.lower().endswith(".pdf"):
            write_pdf(found, path)
            if not Path(path).exists():
                raise OSError(tr("the file could not be written"))
        else:
            reports.write(found, path)
