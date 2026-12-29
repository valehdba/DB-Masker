"""Run a validated plan, watch it, stop it safely."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from dbmasker.engine.preflight import Issue
from dbmasker.engine.runner import JobResult
from dbmasker.engine.validation import Validation
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Badge, Panel, button, form_layout, label, scrolled, splitter
from dbmasker.gui.components.charts import LineChart
from dbmasker.gui.components.grid import DataGrid, framed
from dbmasker.gui.components.options import OptionsPanel, blockers
from dbmasker.gui.design.tokens import SPACE, tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.pages.scan import duration
from dbmasker.gui.services.jobs import JobController, Row


class ConfirmDialog(QDialog):
    """Masking cannot be undone: the verified identity is shown and the database name has to be typed."""

    def __init__(self, parent: QWidget | None, expected: str, facts: list[tuple[str, str]], warnings: list[str],
                 action: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Confirm irreversible masking"))
        self.setMinimumWidth(620)
        self.expected = expected
        layout = QVBoxLayout(self)
        layout.addWidget(label(tr("The original values cannot be recovered with this application."), "section",
                               wrap=True))
        form = form_layout()
        for title, value in facts:
            form.addRow(label(title, "muted"), label(value, wrap=True, selectable=True))
        layout.addLayout(form)
        if warnings:
            layout.addWidget(label(tr("Warnings"), "section"))
            box = QPlainTextEdit("\n".join(warnings))
            box.setReadOnly(True)
            box.setMaximumHeight(110)
            layout.addWidget(box)
        self.backup = QCheckBox(tr("This is an isolated copy, and I can create it again"))
        layout.addWidget(self.backup)
        layout.addWidget(label(tr("Type the database name to continue:  {x}", x=expected)))
        self.name = QLineEdit()
        self.name.setAccessibleName(tr("Database"))
        layout.addWidget(self.name)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.ok = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.ok.setText(action or tr("Mask the data"))
        self.ok.setObjectName("danger")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        self.backup.toggled.connect(lambda _: self._check())
        self.name.textChanged.connect(lambda _: self._check())
        self._check()

    def _check(self) -> None:
        self.ok.setEnabled(self.backup.isChecked() and bool(self.expected) and self.name.text() == self.expected)


def confirm_facts(state: AppState, found: Validation) -> list[tuple[str, str]]:
    who = found.identity
    return [
        (tr("Target"), f"{found.target}  ({tr(found.environment)})"),
        (tr("Host"), f"{state.config.host}:{state.config.port}" if state.config and not state.config.dsn
         else state.config.dsn if state.config else ""),
        (tr("Server reports"), ", ".join(f"{k}={v}" for k, v in who.items() if k not in ("version", "engine"))),
        (tr("Version"), str(who.get("version", ""))),
        (tr("Scope"), tr("{s} schemas, {t} tables, {c} columns, about {r} rows", s=found.schemas, t=found.tables,
                         c=found.columns, r=f"{found.rows:,}")),
        (tr("Mapping"), found.mapping),
        (tr("Recovery"), tr("An interrupted job can be resumed from its checkpoints. To get the originals back, create the "
                            "copy again.")),
    ]


def database_name(state: AppState) -> str:
    """What has to be typed: from the server when it says it."""
    fields = state.identity.fields if state.identity else {}
    for key in ("database", "container", "name"):
        if fields.get(key):
            return str(fields[key])
    return (state.info.database if state.info else "") or (state.config.database if state.config else "")


class ExecutionPage(Page):
    def __init__(self, state: AppState, jobs: JobController, options: OptionsPanel, go) -> None:
        super().__init__(state, tr("Execution Center"), tr("Data is changed in batches, each with its checkpoint in the "
                                                           "same transaction."))
        self.jobs, self.options, self.go = jobs, options, go
        self.validate_button = button(tr("Validate"), lambda: go("validation"), icon="shield-check")
        self.dry_button = button(tr("Dry run"), self.dry_run, icon="eye")
        self.execute_button = button(tr("Execute masking..."), self.execute, "danger", icon="play")
        self.stop_button = button(tr("Safe stop"), jobs.stop, icon="square", tip=tr("Finishes the current batch. The job can "
                                                                                    "be resumed."))
        self.history_button = button(tr("Resume or retry..."), lambda: go("active"), icon="rotate-ccw")
        for widget in (self.validate_button, self.dry_button, self.execute_button, self.stop_button, self.history_button):
            self.actions.addWidget(widget)
        top = Panel()
        head = QHBoxLayout()
        self.badge = Badge("UNKNOWN")
        self.message = label("", wrap=True)
        head.addWidget(self.badge)
        head.addWidget(self.message, 1)
        top.body.addLayout(head)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(False)
        top.body.addWidget(self.bar)
        self.numbers: dict[str, object] = {}
        line = QGridLayout()
        line.setHorizontalSpacing(SPACE * 3)
        for index, (key, title) in enumerate((
            ("tables", tr("Tables")), ("rows", tr("Rows")), ("speed", tr("Rows per second")), ("elapsed", tr("Duration")),
            ("remaining", tr("Remaining (estimate)")), ("failed", tr("Failed tables")), ("retries", tr("Retries")),
        )):
            value = self.numbers[key] = label("–")
            line.addWidget(label(title, "small"), 0, index)
            line.addWidget(value, 1, index)
        top.body.addLayout(line)
        self.layout_.addWidget(top)

        self.grid = DataGrid([
            Col(tr("Table"), lambda r: r.table, 200), Col(tr("Part"), lambda r: r.part, 60),
            Col(tr("Status"), lambda r: r.status, 120, lambda r: tr(r.status),
                tone=lambda r: {"preview": "ok", "waiting": "idle"}.get(r.status) or tone_of(r.status)),
            Col(tr("Progress"), self._share, 130, lambda r: "" if self._share(r) is None else f"{self._share(r):.0%}",
                bar=self._share),
            Col(tr("Rows"), lambda r: r.done, 110, number=True), Col(tr("Rows/s"), lambda r: round(r.speed) or None, 90, number=True),
            Col(tr("Duration"), lambda r: r.seconds, 90, lambda r: duration(r.seconds) if r.began else "", number=True),
            Col(tr("Remaining (estimate)"), lambda r: r.remaining, 120, lambda r: duration(r.remaining), number=True),
            Col(tr("Retries"), lambda r: r.retries, 70, number=True), Col(tr("Checkpoint"), lambda r: r.checkpoint, 100),
            Col(tr("Worker"), lambda r: r.worker, 150), Col(tr("Strategy"), lambda r: r.strategy, 220),
            Col(tr("Message"), lambda r: r.message, 320),
        ], "workers", empty=("play", tr("No job is running"), tr("Progress of each table and worker appears here.")))
        self.issues = DataGrid([
            Col(tr("Level"), lambda i: i.level, 100, lambda i: tr(i.level), tone=lambda i: "fail" if i.level == "error"
                else "warn"), Col(tr("Object"), lambda i: i.table, 200), Col(tr("Message"), lambda i: i.message, 700),
        ], "issues", empty=("info", tr("No messages"), tr("Problems and advice of the last job appear here.")))
        self.tabs = QTabWidget()
        self.tabs.addTab(framed(self.grid), tr("Workers"))
        self.tabs.addTab(framed(self.issues), tr("Messages"))
        main = Panel()
        main.body.addWidget(self.tabs, 1)
        charts = QHBoxLayout()
        self.speed, self.batch = LineChart(tr("rows/s")), LineChart("ms")
        for title, chart in ((tr("Rows per second"), self.speed), (tr("Time per batch"), self.batch)):
            chart.empty_text = tr("Unavailable: no measurements yet")
            holder = QVBoxLayout()
            holder.addWidget(label(title, "muted"))
            holder.addWidget(chart, 1)
            charts.addLayout(holder)
        main.body.addLayout(charts)
        self.side = Panel(tr("Job options"))
        self.layout_.addWidget(splitter(main, self.side, sizes=(920, 270), name="execution"), 1)
        self.holder = scrolled(QWidget())
        self.side.body.addWidget(self.holder, 1)
        for signal in (state.validation_changed, state.plan_changed, state.connection_changed, state.busy_changed):
            signal.connect(lambda *_: self.refresh())
        jobs.changed.connect(self._progress)
        jobs.refused.connect(self._refused)
        jobs.finished.connect(self._finished)
        self.refresh()

    def shown(self) -> None:
        self.refresh()

    @staticmethod
    def _share(row: Row) -> float | None:
        if row.status in ("done", "preview"):
            return 1.0
        # totals are estimates of the catalog: never 100% before the table is finished
        return min(0.99, row.done / row.total) if row.total and row.done else None

    def refresh(self) -> None:
        state, why = self.state, blockers(self.state)
        idle = not state.busy
        self.execute_button.setEnabled(idle and not why)
        self.execute_button.setToolTip(" ".join(why))
        self.dry_button.setEnabled(idle and not blockers(state, validated=False))
        self.dry_button.setToolTip(" ".join(blockers(state, validated=False)))
        self.stop_button.setEnabled(self.jobs.running and not self.jobs.stopping)
        self.history_button.setEnabled(idle)
        self.options.setEnabled(not self.jobs.running)
        if not self.jobs.running and self.jobs.result is None:
            self.badge.set(state.environment)
            self.message.setText(" ".join(why) if why else tr("Ready. The plan is approved and validated."))
        self._progress()

    def _progress(self) -> None:
        jobs = self.jobs
        self.stop_button.setEnabled(jobs.running and not jobs.stopping)
        totals = jobs.totals()
        if jobs.running:
            self.badge.set("CANCELLING" if jobs.stopping else "RUNNING", text=tr("Dry run") if jobs.dry_run else "")
            self.message.setText(jobs.message)
        if not self.isVisible() and jobs.running:
            return
        rows = list(jobs.rows.values())
        if [id(r) for r in rows] != getattr(self, "_shown", None):
            self._shown = [id(r) for r in rows]
            self.grid.set_records(rows)
        else:
            self.grid.model.touch()
        share = totals["rows"] / totals["total"] if totals["total"] else 0
        finished = totals["tables"] and totals["finished"] == totals["tables"]
        self.bar.setValue(1000 if finished else min(990, int(1000 * share)))
        numbers = {"tables": f"{totals['finished']} / {totals['tables']}", "rows": f"{totals['rows']:,} / ~{totals['total']:,}",
                   "speed": f"{totals['speed']:,.0f}" if jobs.running else "–", "elapsed": duration(totals["elapsed"]),
                   "remaining": duration(totals["remaining"]), "failed": str(totals["failed"]),
                   "retries": str(totals["retries"])}
        for key, text in numbers.items():
            self.numbers[key].setText(text if totals["tables"] else "–")
        self.speed.set(list(jobs.speeds))
        self.batch.set(list(jobs.batches))

    # -- actions -----------------------------------------------------------------------
    def dry_run(self) -> None:
        if not blockers(self.state, validated=False):
            self.issues.set_records([])
            self.jobs.start(self.state.copy_plan(), self.options.options(True))

    def execute(self) -> None:
        state = self.state
        if blockers(state) or state.busy or state.validation is None:
            return
        found = state.validation
        dialog = ConfirmDialog(self, database_name(state), confirm_facts(state, found),
                               [f"{i.object}: {i.reason}" for i in found.items if i.status in ("WARNING", "UNKNOWN")])
        if dialog.exec() == QDialog.DialogCode.Accepted and not blockers(state):
            self.issues.set_records([])
            self.jobs.start(state.copy_plan(), self.options.options(False))

    def _refused(self, issues: list[Issue]) -> None:
        self.badge.set("BLOCKED")
        self.message.setText(self.jobs.message)
        self.issues.set_records(issues)
        self.tabs.setCurrentIndex(1)

    def _finished(self, result: JobResult) -> None:
        self.issues.set_records([*result.issues, *(Issue("warning", tr("Afterwards"), text) for text in result.advice)]
                                if not result.dry_run else result.issues)
        failed = [t for t in result.tables if t.status not in ("done", "preview")]
        self.badge.set("COMPLETED" if result.ok else "FAILED" if failed or result.constraint_error
                       else "VERIFICATION FAILED")
        self.message.setText(self.jobs.message + (f"  {tr('Restore script')}: {result.restore_script}"
                                                  if result.constraint_error else ""))
        self.refresh()

    def search(self) -> None:
        self.grid.focus_search()

    def export(self) -> None:
        self.go("reports", "execution")
