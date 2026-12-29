"""Executes a masking plan: bounded memory, commit per batch, resumable after any failure."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any

from dbmasker.db import create_adapter
from dbmasker.db.base import TEMP_KEY_COLUMN, Adapter
from dbmasker.engine.copies import find_copies
from dbmasker.engine.helpers import Helpers, transform
from dbmasker.engine.preflight import Issue, Strategy, preflight
from dbmasker.engine.relations import Relations, expand
from dbmasker.engine.split import find_bounds, range_name
from dbmasker.engine.state import JobState, decode_key, encode_key, row_digest
from dbmasker.engine.verify import (
    Check,
    document_parts,
    predict_collisions,
    sample_digests,
    verify_column,
    verify_reference,
    whole,
)
from dbmasker.masking.methods import Masker
from dbmasker.models import Column, ConnectionConfig, ForeignKeyRef, JobOptions, MaskPlan, Table, TablePlan

log = logging.getLogger("dbmasker.run")

SYSTEM_SCHEMAS = {"SYS", "SYSTEM"}
PREVIEW_ROWS = 5


class PreflightError(RuntimeError):
    def __init__(self, issues: list[Issue]) -> None:
        super().__init__("\n".join(str(i) for i in issues))
        self.issues = issues


class Cancelled(Exception):
    pass


@dataclass
class TableProgress:
    table: str
    status: str  # waiting | running | retrying | done | failed | cancelled | preview
    rows_done: int = 0
    rows_total: int = 0
    message: str = ""
    rows_per_second: float = 0.0


@dataclass
class TableResult:
    table: str
    status: str
    rows: int = 0
    seconds: float = 0.0
    error: str = ""
    strategy: str = ""
    methods: dict[str, str] = field(default_factory=dict)
    preview: list[tuple[str, str, str]] = field(default_factory=list)  # column, before, after


@dataclass
class JobResult:
    job_id: str
    dry_run: bool
    started: str
    finished: str = ""
    tables: list[TableResult] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    constraint_error: str = ""  # suspended constraints that could not be restored
    restore_script: str = ""

    @property
    def verified(self) -> bool:
        return not any(c.status == "fail" for c in self.checks)

    @property
    def ok(self) -> bool:
        return (all(t.status in ("done", "preview") for t in self.tables)
                and self.verified and not self.constraint_error)


def derive_secret(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def _first_line(exc: BaseException) -> str:
    # driver messages may carry row values in their DETAIL lines: keep the headline only
    lines = str(exc).strip().splitlines()
    return f"{type(exc).__name__}: {lines[0] if lines else ''}"[:500]


class JobRunner:
    def __init__(
        self,
        config: ConnectionConfig,
        plan: MaskPlan,
        options: JobOptions,
        passphrase: str = "",
        resume: JobState | None = None,
        progress: Callable[[TableProgress], None] | None = None,
        cancel: threading.Event | None = None,
    ) -> None:
        self.config = config
        self.plan = MaskPlan([t for t in plan.tables if t.rules])
        self.options = options
        self.passphrase = passphrase
        self.job = resume
        self.progress = progress or (lambda p: None)
        self.cancel = cancel or threading.Event()
        self.secret = b""
        self.db_checkpoints = False
        self.shapes: dict = {}
        self.linked = False  # linked columns are being masked: sessions must allow it
        self._state_lock = threading.Lock()
        self._state_saved = 0.0
        self.helpers = Helpers({}, 1)
        self.workers = max(1, min(options.workers, 16))
        self._slots = threading.BoundedSemaphore(self.workers)  # one per working connection

    # -- setup -----------------------------------------------------------------
    def _prepare_job(self) -> None:
        if self.job is None:
            self.job = JobState(
                job_id=JobState.new_id(),
                created=dt.datetime.now().isoformat(timespec="seconds"),
                connection=self.config.public_dict(),
                plan=self.plan.to_dict(),
                options=asdict(self.options),
            )
            if self.passphrase:
                salt = secrets.token_bytes(16)
                self.secret = derive_secret(self.passphrase, salt)
                self.job.passphrase_salt = salt.hex()
                self.job.secret_check = hashlib.sha256(self.secret).hexdigest()[:16]
            else:
                self.secret = secrets.token_bytes(32)
                self.job.secret = self.secret.hex()
            return
        if self.job.secret:
            self.secret = bytes.fromhex(self.job.secret)
        else:
            if not self.passphrase:
                raise ValueError("This job was started with a passphrase: enter it to resume.")
            self.secret = derive_secret(self.passphrase, bytes.fromhex(self.job.passphrase_salt))
            if hashlib.sha256(self.secret).hexdigest()[:16] != self.job.secret_check:
                raise ValueError("Wrong passphrase for this job.")
        self.job.status = "running"

    def _save_state(self, table: str, **changes: Any) -> None:
        assert self.job is not None
        with self._state_lock:
            self.job.tables.setdefault(table, {}).update(changes)
            self.job.save()
            self._state_saved = time.monotonic()

    def _note_rows(self, table: str, rows: int) -> None:
        """Row counts are only informative here: do not write the file for every batch."""
        assert self.job is not None
        with self._state_lock:
            self.job.tables.setdefault(table, {})["rows"] = rows
            if time.monotonic() - self._state_saved >= 1:
                self.job.save()
                self._state_saved = time.monotonic()

    def _rows(self, table: str) -> int:
        """Rows done so far, over all ranges of a split table."""
        if self.job is None:
            return 0
        with self._state_lock:
            entry = self.job.tables.get(table, {})
            names = [table] if not entry.get("ranges") else [
                range_name(table, i) for i in range(len(entry["ranges"]) + 1)]
            return sum(self.job.tables.get(n, {}).get("rows", 0) for n in names)

    # -- run -------------------------------------------------------------------
    def run(self) -> JobResult:
        resume_id = self.job.job_id if self.job else ""
        adapter = create_adapter(self.config)
        adapter.connect()
        try:
            tables, relations, issues, strategies = self._check(adapter, resume_id)
            errors = [i for i in issues if i.level == "error"]
            if errors:
                raise PreflightError(issues)
            by_name = {(t.schema, t.name): t for t in tables}
            if not self.options.dry_run:
                self._prepare_job()
                assert self.job is not None
                if not resume_id:
                    try:
                        self._check_collisions(by_name, issues)
                    except Cancelled:
                        raise PreflightError(
                            [*issues, Issue("error", "-", "stopped before anything was changed")]
                        ) from None
                    if relations is not None:
                        self.job.shapes = [[*node, asdict(c)] for node, c in self.shapes.items()]
                        self._record_constraints(adapter, relations.constraints)
                self.db_checkpoints = self._setup_checkpoints(adapter, issues)
                self.job.save()
                if self.options.verify:
                    self._sample_originals(by_name, strategies)
                self._suspend(adapter, issues, new_job=not resume_id)
            else:
                self.secret = secrets.token_bytes(32)
            advice = adapter.post_mask_advice()
        finally:
            adapter.close()

        result = JobResult(
            job_id=self.job.job_id if self.job else "dry-run",
            dry_run=self.options.dry_run,
            started=dt.datetime.now().isoformat(timespec="seconds"),
            issues=issues,
            advice=advice,
        )
        for table_plan in self.plan.tables:
            self.progress(TableProgress(table_plan.full_name, "waiting"))
        workers = min(self.workers, len(self.plan.tables))
        if not self.options.dry_run:
            self.helpers = Helpers(self._all_maskers(by_name), self.workers)
        try:
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="mask") as pool:
                futures = [
                    pool.submit(
                        self._run_table, by_name[(p.schema, p.table)], p, strategies[p.full_name]
                    )
                    for p in self.plan.tables
                ]
                result.tables = [f.result() for f in futures]
        finally:
            self.helpers.close()
        if not self.options.dry_run:
            if all(t.status == "done" for t in result.tables):
                self._restore(result)
                if self.options.verify:
                    self._verify(by_name, result)
            elif self.job.constraints:
                result.restore_script = str(self.job.restore_script)
                result.issues.append(Issue("warning", "-", "foreign keys stay suspended until the job is "
                                                           "resumed and completes"))
            self._finish(result)
        result.finished = dt.datetime.now().isoformat(timespec="seconds")
        return result

    def validate(self) -> tuple[list[Issue], dict[str, Strategy]]:
        """Preflight only: nothing is written."""
        with create_adapter(self.config) as adapter:
            _, _, issues, strategies = self._check(adapter, "")
        return issues, strategies

    def _check(
        self, adapter: Adapter, resume_id: str
    ) -> tuple[list[Table], Relations | None, list[Issue], dict[str, Strategy]]:
        tables, relations = self._analyse(adapter)
        issues, strategies = preflight(
            adapter, tables, self.plan, self.options, resume_id, set(self.shapes)
        )
        issues += self._local_job_warnings(resume_id)
        issues += [Issue("warning", table, message) for table, message in find_copies(adapter, self.plan)]
        if relations is not None:
            issues += [Issue("error", t, m) for t, m in relations.errors]
            issues += [Issue("warning", t, m) for t, m in relations.warnings]
        return tables, relations, issues, strategies

    # -- foreign keys -----------------------------------------------------------
    def _analyse(self, adapter: Adapter) -> tuple[list[Table], Relations | None]:
        """Load the tables of the plan, adding the columns linked to it by foreign keys."""
        resumed = self.job is not None
        foreign_keys = adapter.foreign_keys() if self.options.mask_foreign_keys and not resumed else []
        schemas = {t.schema for t in self.plan.tables}
        schemas |= {s for fk in foreign_keys for s in (fk.schema, fk.ref_schema)}
        tables = adapter.list_tables(sorted(schemas)) if schemas else []
        if resumed:  # the plan and shapes were fixed when the job started
            assert self.job is not None
            self.shapes = {(s, t, c): Column(**shape) for s, t, c, shape in self.job.shapes}
            self.linked = bool(self.shapes)
            return tables, None
        if not self.options.mask_foreign_keys:
            return tables, None
        relations = expand(self.plan, tables, foreign_keys)
        self.plan, self.shapes = relations.plan, relations.shapes
        self.linked = bool(relations.linked)
        return tables, relations

    def _record_constraints(self, adapter: Adapter, constraints: list[ForeignKeyRef]) -> None:
        """Note how to restore each constraint. Saved with the job before anything is changed."""
        assert self.job is not None
        records = []
        for fk in constraints:
            suspend, restore = adapter.suspend_statement(fk)
            records.append({"fk": asdict(fk), "suspend": suspend, "restore": restore})
        adapter.rollback()
        self.job.constraints = records

    def _suspend(self, adapter: Adapter, issues: list[Issue], new_job: bool) -> None:
        assert self.job is not None
        changes = [r for r in self.job.constraints if r["suspend"]]
        if not changes:
            return
        self.job.restore_script.write_text(
            f"-- DB Masker job {self.job.job_id}: restores the suspended foreign keys\n"
            + "".join(f"{r['restore']};\n" for r in changes),
            encoding="utf-8",
        )
        try:
            for record in changes:
                if adapter.constraint_active(ForeignKeyRef(**record["fk"])):
                    adapter.execute(record["suspend"])
            adapter.commit()
        except Exception as exc:
            adapter.rollback()
            if new_job:  # nothing is masked yet: put back what DDL auto-commit left behind
                if not self._restore_constraints(adapter):
                    self.job.delete()
                    self.job.restore_script.unlink(missing_ok=True)
            raise PreflightError(
                [Issue("error", "-", f"could not suspend a foreign key: {_first_line(exc)}")]
            ) from exc
        issues.append(Issue("warning", "-", f"{len(changes)} foreign key(s) suspended during the job; "
                                            f"restore script: {self.job.restore_script}"))

    def _restore_constraints(self, adapter: Adapter) -> list[str]:
        assert self.job is not None
        failures = []
        for record in self.job.constraints:
            if not record["restore"]:
                continue
            fk = ForeignKeyRef(**record["fk"])
            try:
                if not adapter.constraint_active(fk):
                    adapter.execute(record["restore"])
                adapter.commit()
            except Exception as exc:
                adapter.rollback()
                failures.append(f"{fk.schema}.{fk.table} {fk.name}: {_first_line(exc)}")
        return failures

    def _restore(self, result: JobResult) -> None:
        assert self.job is not None
        if not any(r["restore"] for r in self.job.constraints):
            return
        try:
            with create_adapter(self.config) as adapter:
                failures = self._restore_constraints(adapter)
        except Exception as exc:
            failures = [_first_line(exc)]
        if failures:
            result.constraint_error = "; ".join(failures)
            result.restore_script = str(self.job.restore_script)
            log.error("could not restore foreign keys: %s", result.constraint_error)

    # -- checks -------------------------------------------------------------------
    def _column(self, table: Table, column: str) -> Column:
        return self.shapes.get((table.schema, table.name, column)) or table.column(column)

    def _stop_if_cancelled(self) -> None:
        if self.cancel.is_set():
            raise Cancelled

    def _check_collisions(self, by_name: dict, issues: list[Issue]) -> None:
        """Refuse, before the first write, masking that would break a unique column half way."""
        assert self.job is not None
        errors = []
        for plan in self.plan.tables:
            table = by_name[(plan.schema, plan.table)]
            single = {k.columns[0] for k in table.unique_keys if len(k.columns) == 1}
            for rule in plan.rules:
                if rule.column not in single or rule.method == "nullify":
                    continue
                self.progress(TableProgress(plan.full_name, "waiting", message=f"checking {rule.column}"))
                masker = Masker(rule, self._column(table, rule.column), self.secret)
                with create_adapter(self.config) as reader, create_adapter(self.config) as lookup:
                    found = predict_collisions(
                        reader, lookup, table, rule.column, masker, self._stop_if_cancelled
                    )
                if found:
                    errors.append(Issue("error", plan.full_name, (
                        f"{rule.column}: '{rule.method}' would produce values that other rows already "
                        "hold, violating the unique constraint. Use Keyed hash or Fake email")))
        if errors:
            raise PreflightError(issues + errors)

    def _sample_originals(self, by_name: dict, strategies: dict[str, Strategy]) -> None:
        """Fingerprint some originals of each table that has not been written to yet."""
        assert self.job is not None
        with create_adapter(self.config) as adapter:
            for plan in self.plan.tables:
                name = plan.full_name
                if name in self.job.samples or name in self.job.tables:
                    continue
                strategy = strategies[name]
                masked = {r.column for r in plan.rules}
                key = strategy.key_columns if strategy.mode == "key" else []
                self.job.samples[name] = sample_digests(
                    adapter, by_name[(plan.schema, plan.table)], [r.column for r in plan.rules],
                    [] if masked & set(key) else key, self.secret,
                    self._parts(by_name[(plan.schema, plan.table)], plan),
                )
                adapter.rollback()
        self.job.save()

    def _parts(self, table: Table, plan: TablePlan) -> dict:
        """How verification splits document columns into the values they hold."""
        return {
            r.column: document_parts(Masker(r, self._column(table, r.column), self.secret))
            for r in plan.rules if r.method == "document"
        }

    def _verify(self, by_name: dict, result: JobResult) -> None:
        assert self.job is not None
        try:
            with create_adapter(self.config) as adapter:
                for plan in self.plan.tables:
                    table = by_name[(plan.schema, plan.table)]
                    samples = self.job.samples.get(plan.full_name, {})
                    parts = self._parts(table, plan)
                    for rule in plan.rules:
                        self.progress(TableProgress(plan.full_name, "verifying", message=rule.column))
                        result.checks.append(verify_column(
                            adapter, table, rule.column, rule.method, samples.get(rule.column, {}),
                            self.secret, self._stop_if_cancelled, parts.get(rule.column, whole),
                        ))
                    self.progress(TableProgress(plan.full_name, "done", table.row_estimate, table.row_estimate))
                for record in self.job.constraints:
                    result.checks.append(verify_reference(adapter, ForeignKeyRef(**record["fk"])))
        except Cancelled:
            result.checks.append(Check("-", "-", "verification", "info", "cancelled by the user"))
        except Exception as exc:  # the data is masked: report that it could not be proven
            log.error("verification failed: %s", _first_line(exc))
            result.checks.append(Check("-", "-", "verification", "fail", f"did not finish: {_first_line(exc)}"))

    def _local_job_warnings(self, current_job: str) -> list[Issue]:
        """Unfinished jobs without a checkpoint table are only visible on this computer."""
        here = self.config.public_dict()
        planned = {t.full_name for t in self.plan.tables}
        found = []
        for job in JobState.unfinished():
            same = all(job.connection.get(k) == here.get(k) for k in ("engine", "host", "port", "database", "dsn"))
            if job.job_id != current_job and same and planned & set(job.tables):
                found.append(Issue("warning", "-", f"unfinished job {job.job_id} touched these tables: "
                                                   "resuming it is safer than masking again"))
        return found

    def _setup_checkpoints(self, adapter: Adapter, issues: list[Issue]) -> bool:
        assert self.job is not None
        previous = self.job.tables.get("__mode__", {}).get("database")
        usable = True
        try:
            if adapter.default_schema().upper() in SYSTEM_SCHEMAS:
                usable = False  # never create objects in SYS / SYSTEM
            else:
                adapter.ensure_checkpoint_table()
                # the table may belong to another user: prove that we can write to it
                adapter.save_checkpoint(self.job.job_id, "__probe__", "{}")
                adapter.rollback()
        except Exception as exc:
            adapter.rollback()
            log.warning("checkpoint table unavailable: %s", _first_line(exc))
            usable = False
        if previous is not None:
            if previous and not usable:
                raise RuntimeError("The checkpoint table used by this job is not accessible any more.")
            usable = previous
        self.job.tables["__mode__"] = {"database": usable}
        if not usable:
            issues.append(Issue("warning", "-", "progress is journalled in a local file "
                                                "(no checkpoint table): resume this job from this computer"))
        return usable

    def _finish(self, result: JobResult) -> None:
        assert self.job is not None
        statuses = {t.status for t in result.tables}
        if statuses <= {"done"} and not result.constraint_error:
            self.job.status = "completed"
            self.job.secret = ""  # the key is not needed any more
            self.job.samples = {}
            for entry in self.job.tables.values():
                entry.pop("ranges", None)
            if self.db_checkpoints:
                try:
                    with create_adapter(self.config) as adapter:
                        adapter.delete_checkpoints(self.job.job_id)
                except Exception as exc:
                    log.warning("could not clean checkpoints: %s", _first_line(exc))
        else:
            self.job.status = "cancelled" if "cancelled" in statuses else "failed"
        self.job.save()

    # -- one table ---------------------------------------------------------------
    def _run_table(self, table: Table, plan: TablePlan, strategy: Strategy) -> TableResult:
        name = plan.full_name
        result = TableResult(
            table=name, status="done", strategy=strategy.describe(),
            methods={r.column: r.method for r in plan.rules},
        )
        started = time.monotonic()
        adapter: Adapter | None = None
        try:
            columns = [r.column for r in plan.rules]
            maskers = [Masker(r, self._column(table, r.column), self.secret) for r in plan.rules]
            if self.options.dry_run:
                adapter = self._open()
                self._preview(adapter, table, columns, maskers, result)
            else:
                result.rows, ranges = self._mask_table(table, name, strategy, columns, maskers)
                if ranges > 1:
                    result.strategy += f", {ranges} ranges shared by up to {self.workers} workers"
        except Cancelled:
            result.status = "cancelled"
            result.rows = self._rows(name)
        except Exception as exc:  # one failing table must not take the application down
            log.error("masking %s failed: %s", name, _first_line(exc))
            result.status, result.error = "failed", _first_line(exc)
            result.rows = self._rows(name)
        finally:
            if adapter is not None:
                adapter.close()
        result.seconds = round(time.monotonic() - started, 2)
        if self.job and not self.options.dry_run:
            self._save_state(name, status=result.status, error=result.error)
        self.progress(TableProgress(name, result.status, result.rows, table.row_estimate, result.error))
        return result

    def _all_maskers(self, by_name: dict) -> dict[str, list[Masker]]:
        found = {}
        for plan in self.plan.tables:
            table = by_name[(plan.schema, plan.table)]
            try:
                found[plan.full_name] = [
                    Masker(r, self._column(table, r.column), self.secret) for r in plan.rules]
            except Exception as exc:  # reported by the table itself
                log.debug("no helpers for %s: %s", plan.full_name, type(exc).__name__)
        return found

    def _open(self) -> Adapter:
        adapter = create_adapter(self.config)
        adapter.connect()
        adapter.set_lock_timeout(self.options.lock_timeout_s)
        if self.linked:
            adapter.allow_reference_updates()
        return adapter

    def _preview(self, adapter, table, columns, maskers, result: TableResult) -> None:
        rows = adapter.sample_rows(table, columns, 200)
        result.status, result.rows = "preview", len(rows)
        shown = [0] * len(columns)
        for row in rows:
            new = transform(maskers, [row])[0]  # transform everything: surfaces bad values early
            for i, (before, after) in enumerate(zip(row, new, strict=True)):
                if before not in (None, "") and shown[i] < PREVIEW_ROWS:
                    shown[i] += 1
                    result.preview.append((columns[i], str(before)[:200], "NULL" if after is None else str(after)[:200]))

    def _mask_table(self, table, name, strategy, columns, maskers) -> tuple[int, int]:
        """``(rows, number of ranges)``."""
        if strategy.mode == "rowid":
            rows = self._with_retries(
                table, name, lambda a: self._mask_by_row_id(a, table, name, columns, maskers))
            return rows, 1
        keys = strategy.key_columns
        bounds = self._with_retries(table, name, lambda a: self._prepare_key(a, table, name, keys))
        started, before = time.monotonic(), self._rows(name)
        total = len(bounds) + 1
        finished: list[int] = []

        def report() -> None:
            done, elapsed = self._rows(name), time.monotonic() - started
            self.progress(TableProgress(
                name, "running", done, max(table.row_estimate, done),
                f"{len(finished)} of {total} ranges done" if bounds else "",
                (done - before) / elapsed if elapsed else 0.0,
            ))

        failed = threading.Event()

        def work(index: int) -> None:
            part = range_name(name, index) if bounds else name
            lower = bounds[index - 1] if index else None
            upper = bounds[index] if index < len(bounds) else None
            try:
                self._with_retries(table, part, lambda a: self._mask_range(
                    a, table, part, keys, columns, maskers, lower, upper, report, failed), failed)
                finished.append(index)
            except Cancelled:
                raise
            except Exception:
                failed.set()  # no point in letting the other ranges run on
                raise

        if not bounds:
            work(0)
        else:
            self.helpers.start()
            with ThreadPoolExecutor(min(self.workers, total), thread_name_prefix="range") as pool:
                errors = [f.exception() for f in [pool.submit(work, i) for i in range(total)]]
            real = [e for e in errors if e is not None and not isinstance(e, Cancelled)]
            if real:
                raise real[0]
            if any(errors):
                raise Cancelled
        if keys == [TEMP_KEY_COLUMN]:
            self._with_retries(table, name, lambda a: self._drop_temp_key(a, table))
        return self._rows(name), total

    def _prepare_key(self, adapter: Adapter, table: Table, name: str, keys: list[str]) -> list[tuple]:
        """Add a temporary key if needed and fix the ranges. Saved before the first write."""
        assert self.job is not None
        entry = self.job.tables.get(name, {})
        saved = entry.get("ranges")
        if saved:
            if entry.get("keys") != keys:
                raise RuntimeError(self._key_changed(entry.get("keys"), keys))
            parts = [range_name(name, i) for i in range(len(saved) + 1)]
        else:
            parts = [name]
        checkpoints = [self._load(adapter, part) for part in parts]
        for part, checkpoint in zip(parts, checkpoints, strict=True):
            self._note_rows(part, checkpoint.get("rows", 0))
        temporary = keys == [TEMP_KEY_COLUMN]
        if temporary and not all(c.get("done") for c in checkpoints):
            if not adapter.has_column(table.schema, table.name, TEMP_KEY_COLUMN):
                self.progress(TableProgress(name, "running", message="adding temporary key column"))
                adapter.rollback()
                adapter.add_temp_key(table)
            adapter.rollback()
        if saved:
            return [decode_key(b) for b in saved]
        if checkpoints[0] or self.workers == 1 or self.options.split_rows <= 0:
            return []  # already under way as a whole, or nothing to share
        self.progress(TableProgress(name, "running", 0, table.row_estimate, "looking for key ranges"))
        bounds = find_bounds(
            adapter, table, keys, self.workers, self.options.split_rows, self._stop_if_cancelled)
        if bounds:
            self._save_state(name, ranges=[encode_key(b) for b in bounds], keys=keys)
            if self.db_checkpoints:
                # rows made in advance: concurrent first inserts would deadlock on MySQL
                state = json.dumps({"rows": 0, "done": False, "keys": keys})
                for index in range(len(bounds) + 1):
                    adapter.save_checkpoint(self.job.job_id, range_name(name, index), state)
                adapter.commit()
        return bounds

    @staticmethod
    def _key_changed(old: Any, new: list[str]) -> str:
        return (f"the key of this table changed since the job started (was {old}, now {new}): "
                "restore the old key to resume")

    @staticmethod
    def _drop_temp_key(adapter: Adapter, table: Table) -> None:
        if adapter.has_column(table.schema, table.name, TEMP_KEY_COLUMN):
            adapter.rollback()
            adapter.drop_temp_key(table)

    def _with_retries(self, table: Table, name: str, action: Callable[[Adapter], Any],
                      stop: threading.Event | None = None) -> Any:
        """Run ``action`` on a fresh connection, again after transient errors. Holds a worker slot."""
        with self._slots:
            return self._attempts(table, name, action, stop)

    def _attempts(self, table: Table, name: str, action: Callable[[Adapter], Any],
                  stop: threading.Event | None) -> Any:
        attempts = 0
        progress_mark = -1
        while True:
            adapter = None
            try:
                if self.cancel.is_set() or (stop is not None and stop.is_set()):
                    raise Cancelled
                adapter = self._open()
                return action(adapter)
            except Cancelled:
                raise
            except Exception as exc:
                transient = adapter.is_transient(exc) if adapter else self._is_connect_error(exc)
                done = self.job.tables.get(name, {}).get("rows", 0) if self.job else 0
                if done > progress_mark:  # progress since the last failure resets the budget
                    attempts, progress_mark = 0, done
                attempts += 1
                if not transient or attempts > self.options.max_retries:
                    raise
                delay = min(2 ** attempts, 60)
                log.warning("%s: %s; retry %d in %ds", name, _first_line(exc), attempts, delay)
                self.progress(TableProgress(table.full_name, "retrying", self._rows(table.full_name),
                                            table.row_estimate,
                                            f"{_first_line(exc)} (retry {attempts} in {delay}s)"))
                if self.cancel.wait(delay):
                    raise Cancelled from None
            finally:
                if adapter is not None:
                    adapter.rollback()
                    adapter.close()

    def _is_connect_error(self, exc: BaseException) -> bool:
        probe = create_adapter(self.config)
        return probe.is_transient(exc) or isinstance(exc, (ConnectionError, TimeoutError, OSError))

    def _batch_size(self, table: Table, columns: list[str]) -> int:
        """Smaller batches for unbounded text (CLOB, text, nvarchar(max)) so memory stays bounded."""
        unbounded = any(
            c.kind in ("string", "json", "xml") and c.max_length is None for c in map(table.column, columns) if c
        )
        return min(self.options.batch_size, 200) if unbounded else self.options.batch_size

    # -- checkpoints ---------------------------------------------------------------
    def _load(self, adapter: Adapter, name: str) -> dict:
        assert self.job is not None
        if self.db_checkpoints:
            raw = adapter.load_checkpoint(self.job.job_id, name)
            adapter.rollback()
            return json.loads(raw) if raw else {}
        return dict(self.job.tables.get(name, {}).get("checkpoint", {}))

    def _commit(self, adapter: Adapter, name: str, checkpoint: dict, pending: dict) -> None:
        """Make the batch and its checkpoint durable together."""
        assert self.job is not None
        if self.db_checkpoints:
            adapter.save_checkpoint(self.job.job_id, name, json.dumps(checkpoint))
            adapter.commit()
            self._note_rows(name, checkpoint["rows"])
            return
        # Local journal: record the intent first so that a crash around COMMIT can be resolved.
        previous = self.job.tables.get(name, {}).get("checkpoint", {})
        self._save_state(name, checkpoint={**previous, "pending": pending})
        adapter.commit()
        self._save_state(name, rows=checkpoint["rows"], checkpoint=checkpoint)

    def _resolve_pending(self, adapter, table, keys, columns, checkpoint: dict, lower, upper) -> dict:
        """Did the batch that was in flight during a crash reach the database?"""
        pending = checkpoint.pop("pending", None)
        if not pending:
            return checkpoint
        rows = adapter.fetch_batch(
            table, keys, columns, decode_key(checkpoint.get("last_key")) or lower, pending["size"], upper
        )
        adapter.rollback()
        probe = pending["probe"]
        width = len(keys)
        if probe is None:
            committed = True
        elif len(rows) <= probe:
            committed = False
        elif "before" in pending:
            committed = self._mark(rows[probe][width:]) != pending["before"]
        else:  # job started with an older version
            committed = row_digest(rows[probe][width:]) == pending["digest"]
        if committed:
            checkpoint.update(last_key=pending["last_key"], rows=pending["rows"])
        return checkpoint

    def _mark(self, values: tuple) -> str:
        """Keyed, so that the job file holds nothing that can be guessed back."""
        return hmac.new(self.secret, row_digest(values).encode(), hashlib.sha256).hexdigest()

    # -- strategies -------------------------------------------------------------
    def _mask_range(self, adapter, table, name, keys, columns, maskers, lower, upper, report, stop) -> None:
        """Mask the rows after ``lower`` up to ``upper`` (None: open end) in committed batches."""
        checkpoint = self._load(adapter, name)
        if checkpoint.get("done"):
            return
        if checkpoint.get("keys", keys) != keys:
            raise RuntimeError(self._key_changed(checkpoint["keys"], keys))
        checkpoint = self._resolve_pending(adapter, table, keys, columns, checkpoint, lower, upper)
        last_key = decode_key(checkpoint.get("last_key")) or lower
        done = checkpoint.get("rows", 0)
        width = len(keys)
        size = self._batch_size(table, columns)
        while True:
            if self.cancel.is_set() or stop.is_set():
                raise Cancelled
            batch = adapter.fetch_batch(table, keys, columns, last_key, size, upper)
            if not batch:
                break
            updates = []
            probe, before = None, ""
            originals = [row[width:] for row in batch]
            for row, old, new in zip(
                batch, originals, self.helpers.mask(table.full_name, maskers, originals), strict=True
            ):
                updates.append((row[:width], new) if new != old else None)
            for index in range(len(batch) - 1, -1, -1):  # the last row that visibly changes
                if updates[index] and row_digest(updates[index][1]) != row_digest(batch[index][width:]):
                    probe, before = index, self._mark(batch[index][width:])
                    break
            adapter.update_batch(table, keys, columns, [u for u in updates if u])
            last_key = batch[-1][:width]
            done += len(batch)
            checkpoint = {"last_key": encode_key(last_key), "rows": done, "done": False, "keys": keys}
            pending = {"last_key": checkpoint["last_key"], "rows": done, "size": len(batch),
                       "probe": probe, "before": before}
            self._commit(adapter, name, checkpoint, pending)
            report()
            if self.options.pause_ms:
                self.cancel.wait(self.options.pause_ms / 1000)
        checkpoint = {"last_key": encode_key(last_key), "rows": done, "done": True}
        self._commit(adapter, name, checkpoint, {"last_key": checkpoint["last_key"], "rows": done,
                                                 "size": 0, "probe": None, "before": ""})

    def _mask_by_row_id(self, adapter, table, name, columns, maskers) -> int:
        """One transaction: either the whole table is masked or nothing is."""
        checkpoint = self._load(adapter, name)
        checkpoint.pop("pending", None)
        if checkpoint.get("done"):
            return checkpoint.get("rows", 0)
        done, started = 0, time.monotonic()
        for batch in adapter.stream_row_ids(table, columns, self._batch_size(table, columns)):
            if self.cancel.is_set():
                raise Cancelled
            updates = []
            for row_id, old in batch:
                new = transform(maskers, [old])[0]
                if new != old:
                    updates.append((row_id, new))
            adapter.update_by_row_id(table, columns, updates)
            done += len(batch)
            elapsed = time.monotonic() - started
            self.progress(TableProgress(name, "running", done, max(table.row_estimate, done),
                                        "not committed yet", done / elapsed if elapsed else 0.0))
        checkpoint = {"last_key": None, "rows": done, "done": True}
        self._commit(adapter, name, checkpoint, {})
        return done
