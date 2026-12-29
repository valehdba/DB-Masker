"""Run a validated plan, watch it, stop it safely."""

from __future__ import annotations

import datetime as dt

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

from dbmasker.engine import history
from dbmasker.engine.preflight import Issue
from dbmasker.engine.runner import JobResult
from dbmasker.engine.validation import Validation
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Badge, Panel, button, form_layout, label, scrolled, splitter
from dbmasker.gui.components.charts import LineChart
from dbmasker.gui.components.grid import DataGrid, framed
from dbmasker.gui.components.options import OptionsPanel, blockers, needs_person
from dbmasker.gui.components.script_dialog import database_name, save_script
from dbmasker.gui.components.steps import StepsBar
from dbmasker.gui.design.tokens import SPACE, tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.pages.plan import seal_or_ask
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
        (tr("Expected time"), expected_time(state, found.rows)),
        (tr("Mapping"), found.mapping),
        (tr("Recovery"), tr("An interrupted job can be resumed from its checkpoints. To get the originals back, create the "
                            "copy again.")),
    ]


def expected_time(state: AppState, rows: int) -> str:
    """From the speed of the last finished job on this database. A guess, and shown as one."""
    source = state.config.label() if state.config else ""
    for job in history.entries("job", 40):
        if job.get("source") != source or job.get("status") != "Completed":
            continue
        try:
            took = (dt.datetime.fromisoformat(job["finished"]) - dt.datetime.fromisoformat(job["started"])).total_seconds()
            done = sum(t["rows"] for t in job["tables"])
        except (KeyError, TypeError, ValueError):
            continue
        if done >= 1000 and took >= 1:
            return tr("about {x}, by the speed of the last job here", x=duration(rows * took / done))
    return tr("shown a few seconds after the start")


def clock(moment: dt.datetime | None) -> str:
    if moment is None:
        return "–"
    return f"{moment:%H:%M:%S}" if moment.date() == dt.date.today() else f"{moment:%d.%m %H:%M}"


class ExecutionPage(Page):
    def __init__(self, state: AppState, jobs: JobController, options: OptionsPanel, go) -> None:
        super().__init__(state, tr("Execution Center"), tr("Data is changed in batches, each with its checkpoint in the "
                                                           "same transaction."))
        self.jobs, self.options, self.go = jobs, options, go
        self.script_button = button(tr("SQL script..."), lambda: save_script(self, state), icon="scroll-text",
                                    tip=tr("Writes the plan as an SQL file that a DBA can run by hand"))
        self.dry_button = button(tr("Dry run"), self.dry_run, icon="eye")
        self.execute_button = button(tr("Start masking..."), self.execute, "danger", icon="play")
        self.stop_button = button(tr("Safe stop"), jobs.stop, icon="square", tip=tr("Finishes the current batch. The job can "
                                                                                    "be resumed."))
        self.history_button = button(tr("Resume or retry..."), lambda: go("active"), icon="rotate-ccw")
        for widget in (self.script_button, self.dry_button, self.history_button, self.stop_button, self.execute_button):
            self.actions.addWidget(widget)
        self.steps = StepsBar(state, jobs, go)
        self.layout_.addWidget(self.steps)
        self._approved_here = False
        top = Panel()
        head = QHBoxLayout()
        self.badge = Badge("UNKNOWN")
        self.message = label("", wrap=True)
        head.addWidget(self.badge)
        head.addWidget(self.message, 1)
        top.body.addLayout(head)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(True)
        self.bar.setMinimumHeight(24)
        self.bar.setFormat("")
        top.body.addWidget(self.bar)
        self.numbers: dict[str, object] = {}
        line = QGridLayout()
        line.setHorizontalSpacing(SPACE * 3)
        for index, (key, title) in enumerate((
            ("started", tr("Started")), ("elapsed", tr("Duration")), ("remaining", tr("Remaining (estimate)")),
            ("finish", tr("Finished at (estimate)")), ("tables", tr("Tables")), ("rows", tr("Rows")),
            ("speed", tr("Rows per second")), ("failed", tr("Failed tables")), ("retries", tr("Retries")),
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
        state, why = self.state, needs_person(self.state)
        idle = not state.busy
        self.execute_button.setEnabled(idle and not why)
        self.execute_button.setToolTip(" ".join(why) or tr("Approves and validates the plan, asks once, then masks and "
                                                           "verifies."))
        self.script_button.setEnabled(state.connected and bool(state.plan.rule_count()))
        self.dry_button.setEnabled(idle and not blockers(state, validated=False))
        self.dry_button.setToolTip(" ".join(blockers(state, validated=False)))
        self.stop_button.setEnabled(self.jobs.running and not self.jobs.stopping)
        self.history_button.setEnabled(idle)
        self.options.setEnabled(not self.jobs.running)
        if not self.jobs.running and self.jobs.result is None:
            self.badge.set(state.environment)
            self.message.setText(" ".join(why) if why else tr("Ready. Start masking checks everything first and asks before it changes data."))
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
        finished = totals["tables"] and totals["finished"] == totals["tables"]
        phase, share = totals["phase"], 1.0 if finished else min(0.99, totals["share"])
        # before the first batch nobody knows how long it takes: a moving bar instead of a wrong number
        self.bar.setRange(0, 0 if phase == "Preparing" else 1000)
        self.bar.setValue(int(1000 * share))
        self.bar.setFormat(self._bar_text(phase, share, totals))
        finish = jobs.ended if not jobs.running else None
        if jobs.running and totals["remaining"] is not None:
            finish = dt.datetime.now() + dt.timedelta(seconds=totals["remaining"])
        numbers = {"started": clock(jobs.started), "finish": ("~" if jobs.running and finish else "") + clock(finish),
                   "tables": f"{totals['finished']} / {totals['tables']}", "rows": f"{totals['rows']:,} / ~{totals['total']:,}",
                   "speed": f"{totals['speed']:,.0f}" if jobs.running else "–", "elapsed": duration(totals["elapsed"]),
                   "remaining": duration(totals["remaining"]), "failed": str(totals["failed"]),
                   "retries": str(totals["retries"])}
        for key, text in numbers.items():
            self.numbers[key].setText(text if totals["tables"] else "–")
        self.speed.set(list(jobs.speeds))
        self.batch.set(list(jobs.batches))

    @staticmethod
    def _bar_text(phase: str, share: float, totals: dict) -> str:
        if not totals["tables"]:
            return ""
        if phase == "Preparing":
            return tr("Checking before the first change...")
        if phase == "Verifying":
            return tr("Masked. Verifying: {n} of {t} tables", n=totals["finished"], t=totals["tables"])
        text = f"{share:.0%}"  # a single % at the end is no placeholder of QProgressBar
        if phase and totals["remaining"] is not None:
            text += "  ·  " + tr("about {x} left", x=duration(totals["remaining"]))
        return text

    # -- actions -----------------------------------------------------------------------
    def dry_run(self) -> None:
        if not blockers(self.state, validated=False):
            self.issues.set_records([])
            self.jobs.start(self.state.copy_plan(), self.options.options(True))

    def execute(self) -> None:
        """One button: approve, validate, ask once, run. The first problem stops it and is shown."""
        state = self.state
        if needs_person(state) or state.busy:
            return
        self._approved_here = not state.approved
        if self._approved_here:
            if not seal_or_ask(self, state):
                return
            state.plan_changed.emit()
        if state.validation is not None and state.validation.ready:
            self._confirm()
        elif self.jobs.validate(self.options.options(False), self._validated, self._not_validated):
            self.badge.set("RUNNING", text=tr("Checking..."))
            self.message.setText(tr("Checking the plan against the database. Nothing is changed yet."))

    def _validated(self, found: Validation) -> None:
        if found.ready and not blockers(self.state):
            self._confirm()
            return
        self._withdraw()
        self.state.validation = found  # stays readable on the next page
        self.state.validation_changed.emit()
        self.state.notify(tr("{n} problems stop this job", n=sum(i.blocking for i in found.items)), "fail", "validation")
        self.go("validation")

    def _not_validated(self, text: str) -> None:
        """The check itself broke, for example because the connection was lost."""
        self._withdraw()
        self.badge.set("FAILED")
        self.message.setText(text)
        self.state.notify(text, "fail", "execution")

    def _withdraw(self) -> None:
        """An approval given only for this start does not outlive a cancelled start."""
        if self._approved_here:
            self._approved_here = False
            self.state.withdraw_approval()

    def _confirm(self) -> None:
        state, found = self.state, self.state.validation
        if found is None:
            return
        dialog = ConfirmDialog(self, database_name(state), confirm_facts(state, found),
                               [f"{i.object}: {i.reason}" for i in found.items if i.status in ("WARNING", "UNKNOWN")])
        if dialog.exec() == QDialog.DialogCode.Accepted and not blockers(state):
            self.issues.set_records([])
            self._approved_here = False
            self.jobs.start(state.copy_plan(), self.options.options(False))
        else:
            self._withdraw()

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
