"""Unfinished jobs with their recovery, and the history of finished ones."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import QDialog, QFileDialog, QInputDialog, QLineEdit, QMenu, QTabWidget

from dbmasker import reports
from dbmasker.appdirs import sub_dir
from dbmasker.engine import history
from dbmasker.engine.state import JobState
from dbmasker.gui.common import AppState, Page, show_error, show_exception
from dbmasker.gui.components.basics import Badge, Panel, button, form_layout, label, splitter
from dbmasker.gui.components.grid import DataGrid, framed
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.pages.execution import ConfirmDialog, database_name
from dbmasker.gui.services.jobs import JobController
from dbmasker.models import JobOptions, MaskPlan


def recovery_status(job: JobState, running: bool = False) -> str:
    if running:
        return "Running"
    if job.constraints:
        return "Recovery Required"
    states = {t.get("status") for t in job.tables.values()}
    if job.status == "failed" or "failed" in states:
        return "Partially Completed" if any(t.get("rows") for t in job.tables.values()) else "Failed"
    return "Interrupted" if job.prepared else "Pending"


def belongs_here(state: AppState, job: JobState) -> bool:
    if state.identity is None or state.config is None:
        return False
    if job.target:
        return job.target.get("fields") == state.identity.fields
    here = state.config.public_dict()
    return all(job.connection.get(k) == here.get(k) for k in ("engine", "host", "port", "database", "dsn"))


class ActiveJobsPage(Page):
    def __init__(self, state: AppState, jobs: JobController, go) -> None:
        super().__init__(state, tr("Active Jobs"), tr("Running and unfinished jobs. A job continues where it stopped: no row is "
                                                      "masked twice."))
        self.jobs, self.go = jobs, go
        self.running_id = ""
        self.resume_button = button(tr("Resume"), self.resume, "primary", icon="play")
        self.discard_button = button(tr("Discard..."), self.discard, icon="trash-2")
        self.script_button = button(tr("Restore script"), self.script, icon="file-text")
        for widget in (self.resume_button, self.discard_button, self.script_button):
            self.actions.addWidget(widget)
        self.grid = DataGrid([
            Col(tr("Job"), lambda j: j.job_id, 190),
            Col(tr("Status"), self._status, 170, lambda j: tr(self._status(j)), tone=lambda j: tone_of(self._status(j))),
            Col(tr("Started"), lambda j: j.created.replace("T", " "), 150),
            Col(tr("Database"), lambda j: f"{j.connection.get('host')}/{j.connection.get('database')}", 220),
            Col(tr("Target"), lambda j: j.target.get("alias", ""), 120),
            Col(tr("This database"), lambda j: tr("yes") if belongs_here(state, j) else tr("no"), 110),
            Col(tr("Rows"), lambda j: sum(t.get("rows", 0) for n, t in j.tables.items() if "ranges" not in t), 100,
                number=True),
            Col(tr("Key"), lambda j: tr("passphrase") if j.passphrase_salt else tr("credential store"), 140),
        ], "active-jobs", empty=("activity", tr("No unfinished job"), tr("Interrupted and failed jobs wait here until they "
                                                                         "are resumed or discarded.")))
        self.grid.picked.connect(lambda _: self._pick())
        self.grid.opened.connect(lambda _: self.resume())
        self.tables = DataGrid([
            Col(tr("Table"), lambda r: r[0], 260), Col(tr("Status"), lambda r: r[1], 140, lambda r: tr(r[1]),
                                                       tone=lambda r: tone_of(r[1])),
            Col(tr("Rows"), lambda r: r[2], 110, number=True), Col(tr("Error"), lambda r: r[3], 420)],
            "active-tables", searchable=False)
        below = Panel(tr("Tables of the selected job"))
        below.body.addWidget(self.tables)
        self.layout_.addWidget(splitter(self.grid, below, sizes=(360, 260), vertical=True, name="active"), 1)
        state.history_changed.connect(self.refresh)
        state.connection_changed.connect(self.refresh)
        state.busy_changed.connect(lambda _: self.refresh())
        self.refresh()

    def shown(self) -> None:
        self.refresh()

    def _status(self, job: JobState) -> str:
        return recovery_status(job, self.jobs.running and job.status == "running" and not self.jobs.dry_run
                               and belongs_here(self.state, job))

    def refresh(self) -> None:
        chosen = self._job()
        jobs = JobState.unfinished()
        self.grid.set_records(jobs)
        if chosen:
            for row in range(self.grid.proxy.rowCount()):
                if self.grid.proxy.index(row, 0).data() == chosen.job_id:
                    self.grid.view.selectRow(row)
        self._pick()

    def _job(self) -> JobState | None:
        rows = self.grid.selected()
        return rows[0] if rows else None

    def _pick(self) -> None:
        job = self._job()
        usable = job is not None and not self.state.busy and belongs_here(self.state, job)
        self.resume_button.setEnabled(usable)
        self.discard_button.setEnabled(usable)
        tip = "" if usable or job is None else tr("Connect to the database of this job first.")
        self.resume_button.setToolTip(tip)
        self.discard_button.setToolTip(tip)
        self.script_button.setEnabled(job is not None and job.restore_script.exists())
        self.tables.set_records([(n, t.get("status", ""), t.get("rows", 0), t.get("error", ""))
                                 for n, t in job.tables.items()] if job else [])

    def _secret(self, job: JobState) -> bool:
        if job.passphrase_salt and not self.state.passphrase:
            text, ok = QInputDialog.getText(self, tr("Passphrase"), tr("This job was started with a passphrase:"),
                                            QLineEdit.EchoMode.Password)
            if not ok or not text:
                return False
            self.state.passphrase = text
        return True

    def resume(self) -> None:
        job = self._job()
        if job is None or not self.resume_button.isEnabled() or not self._secret(job):
            return
        try:
            job = JobState.load(job.job_id)
            plan, options = MaskPlan.from_dict(job.plan), JobOptions(**job.options)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            show_exception(self, tr("Cannot resume"), exc)
            return
        if self.jobs.start(plan, options, job):
            self.go("execution")

    def discard(self) -> None:
        job = self._job()
        if job is None or not self.discard_button.isEnabled():
            return
        dialog = ConfirmDialog(
            self, database_name(self.state), [(tr("Job"), job.job_id), (tr("Status"), tr(self._status(job)))],
            [tr("The tables stay partly masked. This job can never be resumed afterwards."),
             *([tr("Foreign keys stay suspended. Restore script: {x}", x=job.restore_script)] if job.constraints else [])],
            tr("Discard job"))
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.jobs.discard(job, lambda: self.state.notify(tr("Job {x} discarded", x=job.job_id), "ok", "active"))

    def script(self) -> None:
        job = self._job()
        if job is not None and job.restore_script.exists():
            show_script(self, job.restore_script)


def show_script(parent, path: Path) -> None:
    from PySide6.QtWidgets import QPlainTextEdit, QVBoxLayout

    dialog = QDialog(parent)
    dialog.setWindowTitle(str(path))
    dialog.resize(760, 420)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(tr("SQL to restore suspended constraints by hand. Resuming the job does the same."), "hint",
                           wrap=True))
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        show_exception(parent, tr("Open failed"), exc)
        return
    box = QPlainTextEdit(text)
    box.setObjectName("code")
    box.setReadOnly(True)
    layout.addWidget(box)
    layout.addWidget(button(tr("Copy"), lambda: QGuiApplication.clipboard().setText(text), icon="copy"))
    dialog.exec()


class HistoryPage(Page):
    def __init__(self, state: AppState, go) -> None:
        super().__init__(state, tr("Job History"), tr("Finished jobs, without any data values."))
        self.go = go
        self.report_button = button(tr("Export report..."), self.export, icon="download")
        self.folder_button = button(tr("Open folder"), lambda: QDesktopServices.openUrl(
            QUrl.fromLocalFile(str(sub_dir("history")))), icon="folder-open")
        self.actions.addWidget(self.report_button)
        self.actions.addWidget(self.folder_button)
        self.grid = DataGrid([
            Col(tr("Job"), lambda j: j["job_id"], 190),
            Col(tr("Status"), lambda j: j["status"], 170, lambda j: tr(j["status"]), tone=lambda j: tone_of(j["status"])),
            Col(tr("Started"), lambda j: j["started"].replace("T", " "), 150), Col(tr("Finished"), lambda j: j["finished"].replace("T", " "), 150),
            Col(tr("Database"), lambda j: j.get("source", ""), 260),
            Col(tr("Tables"), lambda j: len(j["tables"]), 80, number=True),
            Col(tr("Rows"), lambda j: sum(t["rows"] for t in j["tables"]), 110, number=True),
            Col(tr("Verification"), lambda j: j["verification"], 120, lambda j: tr(j["verification"])),
            Col(tr("Ready for approved use"), lambda j: bool(j["release"]["ready"]), 160,
                lambda j: tr("yes") if j["release"]["ready"] else tr("no"),
                tone=lambda j: "ok" if j["release"]["ready"] else "warn"),
        ], "history", empty=("history", tr("No finished job"), tr("Jobs of this application and of the command line are "
                                                                  "listed here.")))
        self.grid.picked.connect(self._pick)
        self.grid.menu = self._menu
        self.grid.opened.connect(lambda j: j and go("verification", j["job_id"]))
        side = Panel(tr("Job details"))
        self.badge = Badge("UNKNOWN")
        self.form = form_layout()
        side.body.addWidget(self.badge)
        side.body.addLayout(self.form)
        self.tabs = QTabWidget()
        self.tables = DataGrid([
            Col(tr("Table"), lambda t: t["table"], 170), Col(tr("Status"), lambda t: t["status"], 100,
                                                             lambda t: tr(t["status"]), tone=lambda t: tone_of(t["status"])),
            Col(tr("Rows"), lambda t: t["rows"], 90, number=True), Col(tr("Seconds"), lambda t: t["seconds"], 80, number=True),
            Col(tr("Strategy"), lambda t: t["strategy"], 200), Col(tr("Error"), lambda t: t["error"], 260)],
            "history-tables", searchable=False)
        self.issues = DataGrid([Col(tr("Level"), lambda i: i["level"], 90, lambda i: tr(i["level"])),
                                Col(tr("Object"), lambda i: i["table"], 150), Col(tr("Message"), lambda i: i["message"], 420)],
                               "history-issues", searchable=False)
        self.tabs.addTab(framed(self.tables), tr("Tables"))
        self.tabs.addTab(framed(self.issues), tr("Messages"))
        side.body.addWidget(self.tabs, 1)
        self.layout_.addWidget(splitter(self.grid, side, sizes=(760, 460), name="history"), 1)
        state.history_changed.connect(self.refresh)
        self.refresh()

    def shown(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        self.grid.set_records(history.entries("job"))
        if self.grid.model.records:
            self.grid.view.selectRow(0)
        self._pick(self.grid.selected()[0] if self.grid.selected() else None)

    def _pick(self, job: dict | None) -> None:
        self.job = job
        self.report_button.setEnabled(job is not None)
        while self.form.rowCount():
            self.form.removeRow(0)
        self.badge.setVisible(job is not None)
        self.tables.set_records(job["tables"] if job else [])
        self.issues.set_records(job.get("issues", []) if job else [])
        if job is None:
            return
        self.badge.set(job["status"])
        context = job.get("context") or {}
        for title, value in ((tr("Job"), job["job_id"]), (tr("Target"), context.get("target", "")),
                             (tr("Mapping"), reports._plain(context.get("mapping", ""))),
                             (tr("Verification"), tr(job["verification"])),
                             (tr("Open for release"), "\n".join(job["release"]["reasons"][:6]) or tr("none"))):
            self.form.addRow(label(title, "muted"), label(str(value), wrap=True, selectable=True))

    def _menu(self, menu: QMenu, rows: list[dict]) -> None:
        menu.addAction(tr("Open verification"), lambda: self.go("verification", rows[0]["job_id"]))
        menu.addAction(tr("Export report..."), self.export)

    def search(self) -> None:
        self.grid.focus_search()

    def export(self) -> None:
        if self.job is None:
            show_error(self, tr("No selection"), tr("Select a job first."))
            return
        path, _ = QFileDialog.getSaveFileName(self, tr("Export report"), f"masking-{self.job['job_id']}.html",
                                              "HTML (*.html);;Excel (*.xlsx);;CSV (*.csv);;JSON (*.json)")
        if path:
            facts = reports.Facts(self.job.get("source", ""), job=self.job)
            try:
                found = reports.build("execution", facts)
                found.sections += reports.build("verification", facts).sections
                reports.write(found, path)
            except OSError as exc:
                show_exception(self, tr("Export failed"), exc)
