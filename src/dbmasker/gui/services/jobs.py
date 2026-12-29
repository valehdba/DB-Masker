"""The running scan and the running job, independent of the page that shows them."""

from __future__ import annotations

import datetime as dt
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from PySide6.QtCore import QObject, QTimer, Signal

from dbmasker.db import create_adapter
from dbmasker.detect import custom
from dbmasker.detect.scanner import TEXT, ScanResult, merge, scan
from dbmasker.engine import approval, history
from dbmasker.engine.runner import JobResult, JobRunner, PreflightError, TableProgress, discard_job
from dbmasker.engine.state import JobState
from dbmasker.engine.validation import Validation
from dbmasker.errors import safe_error
from dbmasker.gui.i18n import tr
from dbmasker.gui.services.session import AppState
from dbmasker.gui.services.tasks import Worker
from dbmasker.models import JobOptions, MaskPlan

#: id -> (label, help, values sampled?, scanner mode, columns read completely)
SCAN_MODES = {
    "metadata": ("Metadata only", "Names and types only. No data is read, so the result stays incomplete.", False,
                 "spread", ()),
    "quick": ("Quick sample", "The first rows of each table.", True, "quick", ()),
    "standard": ("Standard sample", "Rows spread over the whole table and its partitions.", True, "spread", ()),
    "deep": ("Deep text", "Standard, and all text and document columns are read completely.", True, "spread", (TEXT,)),
    "full": ("Full read", "Every column is read completely. Slow on large tables.", True, "spread", ("*",)),
}


@dataclass
class ScanOptions:
    mode: str = "standard"
    sample: int = 200
    schemas: list[str] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)
    kinds: list[str] = field(default_factory=list)
    profile: str = ""


class ScanController(QObject):
    changed = Signal()  # started, progressed or ended

    def __init__(self, state: AppState) -> None:
        super().__init__(state)
        self.state = state
        self.worker: Worker | None = None
        self.done = self.total = 0
        self.table = ""
        self.began = 0.0
        self.options = ScanOptions()

    @property
    def running(self) -> bool:
        return self.worker is not None and self.worker.isRunning()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.began if self.running else 0.0

    def start(self, options: ScanOptions, retry: list[str] | None = None) -> bool:
        state = self.state
        if state.busy or state.config is None:
            return False
        config, old = state.config, state.scan if retry else None
        _, _, reads, mode, deep = SCAN_MODES[options.mode]
        exclusions = [dict(e) for e in state.plan.exclusions]
        if not retry:
            self.options = options
        self.done = self.total = 0
        self.table, self.began = "", time.monotonic()

        def task(worker: Worker) -> tuple[ScanResult, float]:
            began = time.monotonic()
            with create_adapter(config) as adapter:
                found = scan(adapter, options.schemas or None, options.sample if reads else 0,
                             lambda i, n, name: worker.report("scan", (i, n, name)), worker.cancel,
                             profile=options.profile, mode=mode, deep=deep, exclusions=exclusions,
                             tables=retry or options.tables, kinds=options.kinds, rule_set=custom.load())
            if old is not None:
                found = merge(old, found)
            history.record_scan(found, config.label(), time.monotonic() - began)
            return found, time.monotonic() - began

        def finished(value: tuple[ScanResult, float]) -> None:
            result, _ = value
            state.set_scan(result)
            if not state.plan.rule_count() and not state.plan.manifest:
                state.attach_scan()
                state.trusted = True
            text = tr("Scan finished: {n} sensitive columns in {t} tables", n=len(result.findings),
                      t=len(result.manifest.tables))
            open_ = result.cancelled or bool(result.errors)
            state.notify(tr("Scan is incomplete. ") + text if open_ else text, "warn" if open_ else "ok", "scan")
            state.history_changed.emit()

        self.worker = state.run(task, finished, lambda text: state.notify(text, "fail", "scan"), self._progress,
                                self.changed.emit)
        self.changed.emit()
        return True

    def retry_failed(self) -> bool:
        names = self.failed_tables()
        return bool(names) and self.start(self.options, retry=names)

    def failed_tables(self) -> list[str]:
        if self.state.scan is None:
            return []
        return [f"{t.schema}.{t.table}" for t in self.state.scan.manifest.tables
                if t.status in ("failed", "cancelled", "denied", "rows hidden")]

    def cancel(self) -> None:
        if self.worker is not None:
            self.worker.cancel.set()

    def _progress(self, latest: dict) -> None:
        if "scan" in latest:
            self.done, self.total, self.table = latest["scan"]
            self.changed.emit()


@dataclass
class Row:
    """One worker's part of a table, as the execution page lists it."""

    table: str
    part: str = ""
    worker: str = ""
    status: str = "waiting"
    done: int = 0
    total: int = 0
    speed: float = 0.0
    retries: int = 0
    batch_ms: float = 0.0
    checkpoint: str = ""
    message: str = ""
    strategy: str = ""
    began: float = 0.0
    ended: float = 0.0

    @property
    def seconds(self) -> float:
        return (self.ended or time.monotonic()) - self.began if self.began else 0.0

    @property
    def remaining(self) -> float | None:
        if self.status != "running" or not self.speed or not self.total or self.done >= self.total:
            return None
        return (self.total - self.done) / self.speed


class JobController(QObject):
    changed = Signal()
    finished = Signal(object)  # JobResult
    refused = Signal(object)  # list of issues: nothing was changed

    def __init__(self, state: AppState) -> None:
        super().__init__(state)
        self.state = state
        self.worker: Worker | None = None
        self.rows: dict[tuple[str, str], Row] = {}
        self.result: JobResult | None = None
        self.message = ""
        self.stopping = False
        self.dry_run = True
        self.began = self.took = 0.0
        self.started: dt.datetime | None = None  # wall clock, for people
        self.ended: dt.datetime | None = None
        self.speeds: deque[float] = deque(maxlen=300)
        self.batches: deque[float] = deque(maxlen=300)
        self._last = (0.0, 0)
        self._clock = QTimer(self)
        self._clock.setInterval(1000)
        self._clock.timeout.connect(self._tick)

    @property
    def running(self) -> bool:
        return self.worker is not None and self.worker.isRunning()

    # -- totals ------------------------------------------------------------------------
    def tables(self) -> dict[str, tuple[int, int, str]]:
        """``table -> (rows done, estimated rows, status)``."""
        found: dict[str, tuple[int, int, str]] = {}
        for row in self.rows.values():
            done, total, status = found.get(row.table, (0, 0, row.status))
            found[row.table] = (max(done, row.done), max(total, row.total),
                                status if row.part and status != "waiting" else row.status)
        return found

    def totals(self) -> dict:
        tables = self.tables().values()
        done, total = sum(t[0] for t in tables), sum(max(t[0], t[1]) for t in tables)
        recent = list(self.speeds)[-20:] if self.running else []  # one batch more or less must not move the estimate
        speed = sum(recent) / len(recent) if recent else 0.0
        states = [t[2] for t in tables]
        return {"rows": done, "total": total, "speed": speed,
                "tables": len(states), "finished": sum(s in ("done", "preview") for s in states),
                "failed": states.count("failed"), "retries": sum(r.retries for r in self.rows.values()),
                "elapsed": (time.monotonic() - self.began) if self.running else self.took,
                "remaining": (total - done) / speed if speed and total > done else None, "phase": self.phase(states),
                "share": min(1.0, done / total) if total else 0.0}

    def phase(self, states: list[str] | None = None) -> str:
        """What a running job is doing now: "", "Preparing", "Masking" or "Verifying"."""
        if not self.running:
            return ""
        states = [t[2] for t in self.tables().values()] if states is None else states
        if "verifying" in states:
            return "Verifying"
        if any(s in ("running", "retrying", "done", "preview", "failed") for s in states):
            return "Masking"
        return "Preparing"

    # -- actions -----------------------------------------------------------------------
    def validate(self, options: JobOptions, done, failed=None) -> bool:
        state = self.state
        if state.busy or state.config is None:
            return False
        config, plan, passphrase = state.config, state.copy_plan(), state.passphrase

        def task(_: Worker) -> Validation:
            return JobRunner(config, plan, options, passphrase).inspect()

        def ended(found: Validation) -> None:
            state.validation = found
            state.environment = found.environment
            state.validation_changed.emit()
            done(found)

        state.run(task, ended, failed)
        return True

    def start(self, plan: MaskPlan, options: JobOptions, resume: JobState | None = None) -> bool:
        state = self.state
        if state.busy or state.config is None:
            return False
        config, passphrase = state.config, state.passphrase
        self.rows, self.result, self.message, self.stopping = {}, None, tr("Checking the plan..."), False
        self.speeds.clear()
        self.batches.clear()
        self.dry_run, self.began, self._last = options.dry_run, time.monotonic(), (time.monotonic(), 0)
        self.started, self.ended = dt.datetime.now(), None
        for t in plan.tables:
            found = state.tables.get((t.schema, t.table))
            self.rows[(t.full_name, "")] = Row(t.full_name, total=found.row_estimate if found else 0)

        def task(worker: Worker):
            retries: dict[tuple[str, str], int] = {}
            lock = threading.Lock()

            def report(p: TableProgress) -> None:
                key = (p.table, p.part)
                with lock:
                    if p.retries:
                        retries[key] = retries.get(key, 0) + 1
                    count = retries.get(key, 0)
                worker.report(key, (p, count))

            runner = JobRunner(config, plan, options, passphrase, resume, report, worker.cancel)
            try:
                return runner.run()
            except PreflightError as exc:
                return exc

        self.worker = state.run(task, self._ended, self._failed, self._progress, self._stopped)
        state.active_job = tr("Dry run") if options.dry_run else tr("Masking job")
        self._clock.start()
        self.changed.emit()
        return True

    def stop(self) -> None:
        if self.worker is not None:
            self.stopping = True
            self.worker.cancel.set()
            self.message = tr("Stopping after the current batch...")
            self.changed.emit()

    def discard(self, job: JobState, done) -> None:
        config = self.state.config
        if config is None or self.state.busy:
            return
        self.state.run(lambda _: discard_job(config, job), lambda _: (self.state.history_changed.emit(), done()))

    def revalidate(self, done) -> bool:
        state = self.state
        if state.busy or state.config is None:
            return False
        config, plan, passphrase = state.config, state.copy_plan(), state.passphrase

        def task(worker: Worker) -> MaskPlan:
            with create_adapter(config) as adapter:
                return approval.revalidate(adapter, plan, passphrase, cancel=worker.cancel)

        def ended(fresh: MaskPlan) -> None:
            state.reset_plan(fresh, state.plan_path, saved=False)
            state.trusted = True
            done()

        state.run(task, ended)
        return True

    # -- progress ----------------------------------------------------------------------
    def _progress(self, latest: dict) -> None:
        now = time.monotonic()
        for (table, part), (p, retries) in latest.items():
            row = self.rows.get((table, part)) or self.rows.setdefault((table, part), Row(table, part))
            if p.status == "running" and not row.began:
                row.began = now
            if p.status in ("done", "failed", "cancelled", "preview"):
                row.ended = now
            row.status, row.message, row.retries = p.status, p.message, retries
            row.done = max(row.done, p.part_rows if part else p.rows_done)
            row.total = p.rows_total if not part and p.rows_total else row.total
            row.speed, row.worker = p.rows_per_second or row.speed, p.worker or row.worker
            row.checkpoint, row.batch_ms = p.checkpoint or row.checkpoint, p.batch_ms or row.batch_ms
            if p.batch_ms:
                self.batches.append(p.batch_ms)
            if part and (whole := self.rows.get((table, ""))):  # the table itself: sum of its parts
                whole.done, whole.total = max(whole.done, p.rows_done), max(whole.total, p.rows_total)
                whole.status = p.status if p.status == "running" else whole.status
        if not self.stopping:
            self.message = tr("Running...")
        self.changed.emit()

    def _tick(self) -> None:
        now, rows = time.monotonic(), sum(t[0] for t in self.tables().values())
        then, before = self._last
        if now > then and (rows or self.speeds):  # the checks before the first batch are not masking time
            self.speeds.append(max(0.0, (rows - before) / (now - then)))
        self._last = (now, rows)
        self.state.speed_changed.emit(self.totals())
        self.changed.emit()

    def _stopped(self) -> None:
        self._clock.stop()
        self.took, self.ended = time.monotonic() - self.began, dt.datetime.now()
        self.state.active_job = ""
        self.state.speed_changed.emit({})
        self.changed.emit()

    def _failed(self, text: str) -> None:
        self.message = text
        self.state.notify(text, "fail", "execution")

    def _ended(self, value) -> None:
        state = self.state
        if isinstance(value, PreflightError):
            self.message = tr("The plan did not pass validation. Nothing was changed.")
            state.notify(self.message, "fail", "validation")
            self.refused.emit(value.issues)
            return
        self.result = value
        for t in value.tables:
            row = self.rows.setdefault((t.table, ""), Row(t.table))
            row.status, row.strategy, row.message = t.status, t.strategy, t.error or row.message
            row.done = max(row.done, t.rows)
            row.ended = row.ended or time.monotonic()
        status = history.job_status(value)
        if value.dry_run:
            self.message = tr("Dry run finished: nothing was changed.")
            level = "ok" if value.ok else "warn"
        else:
            self.message = f"{tr(status)} ({value.job_id})"
            level = "ok" if value.ok else "fail"
        state.notify(self.message, level, "execution" if value.dry_run or not value.ok else "verification")
        state.history_changed.emit()
        self.finished.emit(value)


def error_text(exc: BaseException) -> str:
    return safe_error(exc)
