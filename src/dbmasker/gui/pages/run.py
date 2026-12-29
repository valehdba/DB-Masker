"""Validate, preview, execute, monitor and resume masking jobs."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QSpinBox,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from dbmasker.db import create_adapter
from dbmasker.engine.runner import JobResult, JobRunner, PreflightError, TableProgress
from dbmasker.engine.state import JobState
from dbmasker.gui.common import AppState, Worker, button, make_table, page_layout, set_row, show_error
from dbmasker.models import JobOptions, MaskPlan
from dbmasker.report import export_job


class ConfirmDialog(QDialog):
    """Masking cannot be undone, so the database name has to be typed."""

    def __init__(self, parent: QWidget, expected: str, summary: str) -> None:
        super().__init__(parent)
        self.setWindowTitle("Confirm irreversible masking")
        self.setMinimumWidth(520)
        self.expected = expected
        layout = QVBoxLayout(self)
        text = QLabel(summary)
        text.setWordWrap(True)
        layout.addWidget(text)
        self.backup = QCheckBox("This is a copy of the data, or a tested backup exists")
        layout.addWidget(self.backup)
        layout.addWidget(QLabel(f"Type the database name to continue:  {expected}"))
        self.name = QLineEdit()
        layout.addWidget(self.name)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.ok = self.buttons.button(QDialogButtonBox.Ok)
        self.ok.setText("Mask the data")
        self.ok.setObjectName("danger")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        self.backup.toggled.connect(lambda _: self._check())
        self.name.textChanged.connect(lambda _: self._check())
        self._check()

    def _check(self) -> None:
        self.ok.setEnabled(self.backup.isChecked() and self.name.text() == self.expected)


class RunPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.state = state
        self.worker: Worker | None = None
        self.result: JobResult | None = None
        self.rows: dict[str, int] = {}
        layout = page_layout(
            self, "Run",
            "Validate first, then preview. Data is updated in batches with a checkpoint in the same "
            "transaction, so an interrupted job can be resumed without masking anything twice.",
        )

        box = QGroupBox("Options")
        form = QFormLayout(box)
        self.batch = QSpinBox()
        self.batch.setRange(100, 100_000)
        self.batch.setSingleStep(500)
        self.batch.setValue(2000)
        self.workers = QSpinBox()
        self.workers.setRange(1, 16)
        self.workers.setValue(2)
        self.workers.setToolTip("Database connections used at the same time, for several tables or for "
                                "key ranges of one large table")
        self.split = QSpinBox()
        self.split.setRange(0, 1_000_000_000)
        self.split.setSingleStep(100_000)
        self.split.setGroupSeparatorShown(True)
        self.split.setValue(500_000)
        self.split.setSpecialValueText("never")
        self.split.setSuffix(" rows")
        self.split.setToolTip("Tables from this size are divided into key ranges shared by the workers")
        self.pause = QSpinBox()
        self.pause.setRange(0, 60_000)
        self.pause.setSuffix(" ms")
        self.temp_key = QCheckBox("Allow a temporary key column for tables without a primary key "
                                  "(MySQL, SQL Server)")
        self.foreign_keys = QCheckBox("Mask foreign key columns together "
                                      "(constraints are suspended, then restored)")
        self.verify = QCheckBox("Verify after masking")
        self.verify.setChecked(True)
        self.passphrase = QLineEdit()
        self.passphrase.setEchoMode(QLineEdit.Password)
        self.passphrase.setPlaceholderText(
            "optional: same passphrase = same masked values across databases and runs")
        row = QHBoxLayout()
        for label, widget in (("Batch size", self.batch), ("Workers", self.workers), ("Split tables from", self.split),
                              ("Pause between batches", self.pause)):
            row.addWidget(QLabel(label))
            row.addWidget(widget)
            row.addSpacing(12)
        row.addStretch()
        form.addRow(row)
        form.addRow(self.temp_key)
        form.addRow(self.foreign_keys)
        form.addRow(self.verify)
        form.addRow("Passphrase", self.passphrase)
        layout.addWidget(box)

        actions = QHBoxLayout()
        self.validate_button = button("Validate", self.validate)
        self.preview_button = button("Preview (dry run)", self.dry_run)
        self.execute_button = button("Execute masking...", self.execute, "danger")
        self.stop_button = button("Stop", self.stop, tip="Stops after the current batch; resumable")
        self.stop_button.setEnabled(False)
        for widget in (self.validate_button, self.preview_button, self.execute_button, self.stop_button):
            actions.addWidget(widget)
        actions.addStretch()
        self.jobs = QComboBox()
        self.jobs.setMinimumWidth(260)
        self.resume_button = button("Resume", self.resume)
        self.discard_button = button("Discard", self.discard)
        for widget in (QLabel("Unfinished jobs"), self.jobs, self.resume_button, self.discard_button):
            actions.addWidget(widget)
        layout.addLayout(actions)

        self.tabs = QTabWidget()
        self.progress = make_table(["Table", "Status", "Progress", "Rows", "Rows/s", "Message"], stretch=5)
        self.progress.setColumnWidth(0, 220)
        self.progress.setColumnWidth(2, 180)
        self.log = QTextBrowser()
        self.preview = make_table(["Table", "Column", "Current value", "Masked value"], stretch=3)
        for column, width in enumerate((200, 160, 260)):
            self.preview.setColumnWidth(column, width)
        self.checks = make_table(["Result", "Table", "Column", "Check", "Detail"], stretch=4)
        for column, width in enumerate((70, 190, 130, 290)):
            self.checks.setColumnWidth(column, width)
        self.tabs.addTab(self.progress, "Progress")
        self.tabs.addTab(self.preview, "Preview")
        self.tabs.addTab(self.checks, "Verification")
        self.tabs.addTab(self.log, "Messages")
        layout.addWidget(self.tabs, 1)

        bottom = QHBoxLayout()
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        bottom.addWidget(self.summary, 1)
        self.export_button = button("Export run report...", self.export)
        self.export_button.setEnabled(False)
        bottom.addWidget(self.export_button)
        layout.addLayout(bottom)
        self.refresh_jobs()

    # -- helpers ---------------------------------------------------------------
    def _ready(self, need_plan: bool = True) -> bool:
        if self.state.busy:
            return False
        if self.state.config is None:
            show_error(self, "Not connected", "Connect to a database first.")
            return False
        if need_plan and not self.state.plan.rule_count():
            show_error(self, "Empty plan", "Add columns to the masking plan first.")
            return False
        return True

    def _options(self, dry_run: bool) -> JobOptions:
        return JobOptions(
            batch_size=self.batch.value(), workers=self.workers.value(), dry_run=dry_run,
            allow_temp_key=self.temp_key.isChecked(), pause_ms=self.pause.value(),
            mask_foreign_keys=self.foreign_keys.isChecked(), verify=self.verify.isChecked(),
            split_rows=self.split.value(),
        )

    def _set_running(self, running: bool) -> None:
        for widget in (self.validate_button, self.preview_button, self.execute_button,
                       self.resume_button, self.discard_button):
            widget.setEnabled(not running)
        self.stop_button.setEnabled(running)

    def refresh_jobs(self) -> None:
        self.jobs.clear()
        for job in JobState.unfinished():
            c = job.connection
            self.jobs.addItem(f"{job.job_id}  {job.status}  {c.get('host')}/{c.get('database')}", job.job_id)

    def _launch(self, task, done) -> None:
        self.worker = Worker(task, self)
        self.worker.progress.connect(self._on_progress)
        self.worker.succeeded.connect(done)
        self.worker.failed.connect(self._on_error)
        self.worker.finished.connect(lambda: (self._set_running(False), self.refresh_jobs()))
        self._set_running(True)
        self.state.start(self.worker)

    def _on_error(self, message: str) -> None:
        self.summary.setText("Stopped with an error, see Messages.")
        self.log.append(message)
        self.tabs.setCurrentWidget(self.log)

    def stop(self) -> None:
        if self.worker:
            self.worker.cancel.set()
            self.summary.setText("Stopping after the current batch...")

    # -- actions ----------------------------------------------------------------
    def validate(self) -> None:
        if not self._ready():
            return
        config, plan, options = self.state.config, self.state.plan, self._options(False)

        def task(_: Worker):
            return JobRunner(config, plan, options).validate()

        def done(value) -> None:
            issues, strategies = value
            self.log.clear()
            errors = sum(i.level == "error" for i in issues)
            self.log.append(f"Validation: {errors} errors, {len(issues) - errors} warnings\n")
            for issue in issues:
                self.log.append(str(issue))
            self.log.append("")
            for table, strategy in strategies.items():
                self.log.append(f"{table}: {strategy.describe()}")
            self.summary.setText("Fix the errors before running." if errors else "Plan is valid.")
            self.tabs.setCurrentWidget(self.log)

        self._launch(task, done)

    def dry_run(self) -> None:
        if self._ready():
            self._start(self.state.plan, self._options(True), None)

    def execute(self) -> None:
        if not self._ready():
            return
        config, plan = self.state.config, self.state.plan
        summary = (f"Target: {config.label()}\n\n{plan.rule_count()} columns in {len(plan.tables)} tables will be "
                   "overwritten permanently. The original values cannot be recovered from this application.")
        if self.foreign_keys.isChecked():
            summary += ("\n\nLinked foreign key columns are added to the plan. Their constraints are "
                        "suspended during the job and restored when it completes.")
        dialog = ConfirmDialog(self, config.database or config.dsn, summary)
        if dialog.exec() == QDialog.Accepted:
            self._start(plan, self._options(False), None)

    def resume(self) -> None:
        if not self._ready(need_plan=False) or self.jobs.currentData() is None:
            return
        try:
            job = JobState.load(self.jobs.currentData())
            plan, options = MaskPlan.from_dict(job.plan), JobOptions(**job.options)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            show_error(self, "Cannot resume", str(exc))
            return
        current = self.state.config.public_dict()
        if any(job.connection.get(k) != current.get(k) for k in ("engine", "host", "port", "database", "dsn")):
            show_error(self, "Different database", "Connect to the server and database this job was started on.")
            return
        self._start(plan, options, job)

    def discard(self) -> None:
        job_id = self.jobs.currentData()
        if job_id is None or not self._ready(need_plan=False):
            return
        job = JobState.load(job_id)
        current = self.state.config.public_dict()
        if any(job.connection.get(k) != current.get(k) for k in ("engine", "host", "port", "database", "dsn")):
            show_error(self, "Different database", "Connect to the job's database to discard it cleanly.")
            return
        dialog = ConfirmDialog(
            self, self.state.config.database or self.state.config.dsn,
            f"Discard job {job_id}? Tables stay partly masked and cannot be resumed afterwards."
            + (f" Foreign keys stay suspended; restore script: {job.restore_script}" if job.constraints else ""),
        )
        dialog.ok.setText("Discard job")
        if dialog.exec() != QDialog.Accepted:
            return
        config = self.state.config

        def task(_: Worker):
            with create_adapter(config) as adapter:
                if adapter.pending_checkpoints():
                    adapter.delete_checkpoints(job_id)
            job.delete()

        self._launch(task, lambda _: self.summary.setText(f"Job {job_id} discarded."))

    def _start(self, plan: MaskPlan, options: JobOptions, job: JobState | None) -> None:
        config, passphrase = self.state.config, self.passphrase.text()
        self.result = None
        self.export_button.setEnabled(False)
        self.log.clear()
        self.preview.setRowCount(0)
        self.checks.setRowCount(0)
        self.progress.setRowCount(0)
        self.rows = {}
        self.summary.setText("Checking the plan...")

        def task(worker: Worker):
            runner = JobRunner(config, plan, options, passphrase, job, worker.progress.emit, worker.cancel)
            try:
                return runner.run()
            except PreflightError as exc:
                return exc

        self._launch(task, self._on_done)

    def _on_progress(self, p: TableProgress) -> None:
        if p.table not in self.rows:
            row = self.rows[p.table] = self.progress.rowCount()
            self.progress.insertRow(row)
            set_row(self.progress, row, [p.table, "", "", "", "", ""])
            self.progress.setCellWidget(row, 2, QProgressBar())
            self.summary.setText("Running...")
        row = self.rows[p.table]
        bar = self.progress.cellWidget(row, 2)
        if p.status == "done":
            bar.setRange(0, 100)
            bar.setValue(100)
        elif p.rows_total:
            bar.setRange(0, 100)
            # row totals are catalog estimates: never show 100% before the table is finished
            bar.setValue(min(99, int(p.rows_done * 100 / p.rows_total)))
        for column, value in ((1, p.status), (3, f"{p.rows_done:,}" if p.rows_done else ""),
                              (4, f"{p.rows_per_second:,.0f}" if p.rows_per_second else ""), (5, p.message)):
            self.progress.item(row, column).setText(value)
            self.progress.item(row, column).setToolTip(value)

    def _on_done(self, result) -> None:
        if isinstance(result, PreflightError):
            for issue in result.issues:
                self.log.append(str(issue))
            self.summary.setText("The plan did not pass validation. Nothing was changed.")
            self.tabs.setCurrentWidget(self.log)
            return
        self.result = result
        self.export_button.setEnabled(True)
        for issue in result.issues:
            self.log.append(str(issue))
        for table in result.tables:
            self.log.append(f"{table.table}: {table.status}, {table.rows:,} rows, {table.strategy}, "
                            f"{table.seconds}s {table.error}")
            for column, before, after in table.preview:
                row = self.preview.rowCount()
                self.preview.insertRow(row)
                set_row(self.preview, row, [table.table, column, before, after])
        if result.dry_run:
            self.summary.setText("Dry run finished: nothing was changed. Check the preview.")
            self.tabs.setCurrentWidget(self.preview)
            return
        self.log.append("\nBefore you share the masked database:")
        for advice in result.advice:
            self.log.append(f"• {advice}")
        for check in result.checks:
            row = self.checks.rowCount()
            self.checks.insertRow(row)
            set_row(self.checks, row, [check.status.upper(), check.table, check.column, check.name,
                                       check.detail])
        self.tabs.setCurrentWidget(self.log)
        if result.constraint_error:
            self.log.append(f"Foreign keys were NOT restored: {result.constraint_error}\n"
                            f"Restore script: {result.restore_script}")
            self.summary.setText(f"✖ Foreign keys were not restored (job {result.job_id}). See Messages.")
        elif any(t.status != "done" for t in result.tables):
            self.summary.setText(f"Job {result.job_id} is not finished. Fix the cause and press Resume.")
        elif not result.verified:
            self.summary.setText(f"✖ Masked, but verification FAILED (job {result.job_id}).")
            self.tabs.setCurrentWidget(self.checks)
        else:
            self.summary.setText(f"✔ Masking completed (job {result.job_id}). See Messages for follow-up steps.")

    def export(self) -> None:
        if not self.result:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export run report", f"masking-{self.result.job_id}.html",
                                              "HTML (*.html);;JSON (*.json)")
        if path:
            try:
                export_job(self.result, path, self.state.config.label())
            except OSError as exc:
                show_error(self, "Export failed", str(exc))
