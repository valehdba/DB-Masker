"""Everything the pages share: connection, scan, plan, validation, running work, notifications."""

from __future__ import annotations

import datetime as dt
import json
import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Signal

from dbmasker.appdirs import sub_dir
from dbmasker.db.checks import Identity
from dbmasker.detect.coverage import Readiness, assess
from dbmasker.detect.scanner import ScanResult
from dbmasker.engine import approval, targets
from dbmasker.engine.validation import Validation
from dbmasker.gui.services.preferences import preferences
from dbmasker.gui.services.tasks import Worker
from dbmasker.models import ConnectionConfig, Finding, MaskPlan, MaskRule, ServerInfo, Table

log = logging.getLogger("dbmasker.gui")
UNDO_STEPS = 100
Key = tuple[str, str, str]


@dataclass
class Notice:
    text: str
    level: str = "info"  # info | ok | warn | fail
    page: str = ""
    when: str = field(default_factory=lambda: dt.datetime.now().strftime("%H:%M:%S"))


class AppState(QObject):
    connection_changed = Signal()
    plan_changed = Signal()
    tables_changed = Signal()
    scan_changed = Signal()
    validation_changed = Signal()
    history_changed = Signal()
    busy_changed = Signal(bool)
    notified = Signal(object)
    #: {"rows", "total", "speed"} of the running job, or an empty dict
    speed_changed = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.config: ConnectionConfig | None = None
        self.info: ServerInfo | None = None
        self.identity: Identity | None = None
        self.environment = "UNKNOWN"
        self.details: dict[str, str] = {}
        self.plan = MaskPlan()
        self.plan_path = ""
        #: The evidence of the plan comes from a scan of this session, or from an unchanged approved file.
        self.trusted = False
        self.passphrase = ""  # of this session, never stored
        self.tables: dict[tuple[str, str], Table] = {}
        self.scan: ScanResult | None = None
        self.reviews: dict[Key, str] = {}  # approved | rejected | excluded
        self.validation: Validation | None = None
        self.notices: list[Notice] = []
        self.last_duration = 0.0
        self.active_job = ""  # shown in the status bar
        self._saved = self._snapshot()
        self._undo: list[str] = []
        self._redo: list[str] = []
        self._workers: list[Worker] = []
        self._generation = 0

    # -- connection ------------------------------------------------------------------
    @property
    def connected(self) -> bool:
        return self.config is not None

    def set_connection(self, config: ConnectionConfig, info: ServerInfo, identity: Identity | None = None,
                       environment: str = "UNKNOWN", details: dict[str, str] | None = None) -> None:
        """Results that belong to another database are dropped, also those still on their way."""
        changed = self.config is not None and (self.config.label() != config.label() or self.identity != identity)
        self._generation += 1
        self.config, self.info, self.identity = config, info, identity
        self.environment, self.details = environment, dict(details or {})
        self.validation = None
        log.info("connected to %s, environment %s", config.label(), environment)
        if changed:
            self._forget_results()
        self.connection_changed.emit()
        self.validation_changed.emit()

    def disconnect_database(self) -> None:
        self._generation += 1
        self.config = self.info = self.identity = self.validation = None
        self.environment, self.details = "UNKNOWN", {}
        self._forget_results()
        self.connection_changed.emit()
        self.validation_changed.emit()

    def _forget_results(self) -> None:
        self.tables, self.scan, self.reviews = {}, None, {}
        self.reset_plan(MaskPlan())
        self.trusted = False
        self.tables_changed.emit()
        self.scan_changed.emit()

    def refresh_environment(self) -> None:
        self.environment = targets.environment_of(self.identity) if self.identity else "UNKNOWN"
        self.validation = None
        self.connection_changed.emit()
        self.validation_changed.emit()

    # -- background work ---------------------------------------------------------------
    @property
    def busy(self) -> bool:
        return any(w.isRunning() for w in self._workers)

    def start(self, worker: Worker) -> None:
        self._workers = [w for w in self._workers if w.isRunning()]
        self._workers.append(worker)
        worker.finished.connect(lambda: self.busy_changed.emit(self.busy))
        self.busy_changed.emit(True)
        worker.start()

    def run(self, task: Callable[[Worker], Any], done: Callable[[Any], None],
            failed: Callable[[str], None] | None = None, progress: Callable[[dict], None] | None = None,
            finished: Callable[[], None] | None = None) -> Worker:
        """Start ``task``. What it returns is ignored when the connection has changed meanwhile."""
        worker, generation, began = Worker(task, self), self._generation, time.monotonic()

        def current(call: Callable | None) -> Callable:
            def guarded(value: Any) -> None:
                if generation == self._generation and call is not None:
                    call(value)
            return guarded

        worker.succeeded.connect(current(done))
        worker.failed.connect(current(failed or (lambda text: self.notify(text, "fail"))))
        worker.progress.connect(current(progress))

        def ended() -> None:
            self.last_duration = time.monotonic() - began
            if finished is not None:
                finished()

        worker.finished.connect(ended)
        self.start(worker)
        return worker

    def shutdown(self) -> None:
        self._generation += 1  # nothing may touch widgets that are going away
        for worker in self._workers:
            worker.cancel.set()
        for worker in self._workers:
            worker.wait()

    def notify(self, text: str, level: str = "info", page: str = "") -> None:
        notice = Notice(text, level, page)
        self.notices = [notice, *self.notices][:200]
        self.notified.emit(notice)

    # -- scan ----------------------------------------------------------------------------
    def set_scan(self, result: ScanResult) -> None:
        self.scan = result
        self.tables.update({(t.schema, t.name): t for t in result.tables})
        self.reviews = {k: v for k, v in self.reviews.items() if k[:2] in self.tables}
        self.tables_changed.emit()
        self.scan_changed.emit()

    def column(self, schema: str, table: str, column: str):
        found = self.tables.get((schema, table))
        return found.column(column) if found else None

    def planned(self) -> dict[Key, MaskRule]:
        return {(t.schema, t.table, r.column): r for t in self.plan.tables for r in t.rules}

    def review_state(self, finding: Finding, planned: Iterable[Key] | None = None) -> str:
        key = (finding.schema, finding.table, finding.column)
        if key in (self.planned() if planned is None else planned):
            return "In plan"
        return {"approved": "Approved", "rejected": "Rejected", "excluded": "Excluded"}.get(
            self.reviews.get(key, ""), "Excluded" if self.plan.excluded(*key) else "Open")

    # -- plan ----------------------------------------------------------------------------
    def _snapshot(self) -> str:
        data = self.plan.to_dict()
        return json.dumps({k: data[k] for k in ("tables", "exclusions")}, sort_keys=True)

    @property
    def dirty(self) -> bool:
        return self._snapshot() != self._saved

    @property
    def can_undo(self) -> bool:
        return bool(self._undo)

    @property
    def can_redo(self) -> bool:
        return bool(self._redo)

    def edit_plan(self, change: Callable[[MaskPlan], Any]) -> None:
        """Every change of the plan goes through here, so that it can be undone."""
        before = self._snapshot()
        if self.scan is not None and not self.plan.manifest:
            self.plan.manifest = json.loads(json.dumps(self.scan.manifest.to_dict()))
            self.trusted = True
        change(self.plan)
        self.plan.tables = [t for t in self.plan.tables if t.rules]
        if self._snapshot() != before:
            self._undo = [*self._undo, before][-UNDO_STEPS:]
            self._redo = []
            self._plan_touched()

    def _plan_touched(self) -> None:
        self.plan.seal, self.plan.status = {}, "draft"
        self.validation = None
        self.plan_changed.emit()
        self.validation_changed.emit()

    def _travel(self, source: list[str], other: list[str]) -> None:
        if source:
            other.append(self._snapshot())
            data = json.loads(source.pop())
            restored = MaskPlan.from_dict(data)
            self.plan.tables, self.plan.exclusions = restored.tables, restored.exclusions
            self._plan_touched()

    def undo(self) -> None:
        self._travel(self._undo, self._redo)

    def redo(self) -> None:
        self._travel(self._redo, self._undo)

    def reset_plan(self, plan: MaskPlan, path: str = "", saved: bool = True) -> None:
        self.plan, self.plan_path = plan, path
        self._undo, self._redo = [], []
        self._saved = self._snapshot() if saved else ""
        self.validation = None
        self.plan_changed.emit()
        self.validation_changed.emit()

    def attach_scan(self) -> None:
        """Give the plan the evidence of the newest scan."""
        if self.scan is not None:
            self.plan.manifest = json.loads(json.dumps(self.scan.manifest.to_dict()))
            self.trusted = True
            self._plan_touched()

    def add_rule(self, schema: str, table: str, rule: MaskRule) -> None:
        self.add_rules([(schema, table, rule)])

    def add_rules(self, items: Iterable[tuple[str, str, MaskRule]]) -> None:
        items = list(items)

        def change(plan: MaskPlan) -> None:
            index = {(t.schema, t.table): {r.column: r for r in t.rules} for t in plan.tables}
            for schema, table, rule in items:
                index.setdefault((schema, table), {})[rule.column] = rule
            from dbmasker.models import TablePlan

            plan.tables = [TablePlan(s, t, list(rules.values())) for (s, t), rules in index.items()]
            taken = {(s, t, r.column) for s, t, r in items}
            plan.exclusions = [e for e in plan.exclusions
                               if (e["schema"], e["table"], e.get("column", "")) not in taken]

        self.edit_plan(change)

    def remove_rules(self, keys: Iterable[Key]) -> None:
        gone = set(keys)

        def change(plan: MaskPlan) -> None:
            for t in plan.tables:
                t.rules = [r for r in t.rules if (t.schema, t.table, r.column) not in gone]

        self.edit_plan(change)

    def exclude(self, keys: Iterable[Key], reason: str) -> None:
        keys = list(keys)

        def change(plan: MaskPlan) -> None:
            gone = set(keys)
            for t in plan.tables:
                t.rules = [r for r in t.rules
                           if (t.schema, t.table, r.column) not in gone and (t.schema, t.table, "") not in gone]
            kept = [e for e in plan.exclusions if (e["schema"], e["table"], e.get("column", "")) not in gone]
            plan.exclusions = [*kept, *({"schema": s, "table": t, "column": c, "reason": reason} for s, t, c in keys)]

        self.edit_plan(change)

    def readiness(self) -> Readiness:
        return assess(self.plan)

    def seal_plan(self) -> bool:
        """Approve the plan as it is now. False when its evidence is not trusted, or no key can seal it."""
        if not self.trusted:
            return False
        approval.seal(self.plan, self.passphrase)
        return bool(self.plan.seal)

    def withdraw_approval(self) -> None:
        self._plan_touched()

    @property
    def approved(self) -> bool:
        return self.trusted and approval.sealed(self.plan, self.passphrase)

    def save_plan(self, path: str) -> bool:
        """Saves drafts too. Returns whether the file is an approved plan."""
        done = self.approved
        approval.save_plan(self.plan, path)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        approval.save_plan(self.plan, sub_dir("plan-versions") / f"{Path(path).stem}.{stamp}.json")
        self.plan_path, self._saved = path, self._snapshot()
        preferences().remember("plans", path)
        self.plan_changed.emit()
        return done

    def open_plan(self, path: str) -> None:
        plan = approval.load_plan(path)
        self.reset_plan(plan, path)
        self.trusted = approval.sealed(plan, self.passphrase)
        preferences().remember("plans", path)

    def copy_plan(self) -> MaskPlan:
        """For a worker: later edits must not reach a running job."""
        return replace(MaskPlan.from_dict(self.plan.to_dict()))
