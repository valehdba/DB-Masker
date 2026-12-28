"""Executes a masking plan: bounded memory, commit per batch, resumable after any failure."""

from __future__ import annotations

import datetime as dt
import hashlib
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
from dbmasker.engine.preflight import Issue, Strategy, preflight
from dbmasker.engine.state import JobState, decode_key, encode_key, row_digest
from dbmasker.masking.methods import Masker
from dbmasker.models import ConnectionConfig, JobOptions, MaskPlan, Table, TablePlan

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

    @property
    def ok(self) -> bool:
        return all(t.status in ("done", "preview") for t in self.tables)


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
        self._state_lock = threading.Lock()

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

    # -- run -------------------------------------------------------------------
    def run(self) -> JobResult:
        adapter = create_adapter(self.config)
        adapter.connect()
        try:
            schemas = sorted({t.schema for t in self.plan.tables})
            tables = adapter.list_tables(schemas) if schemas else []
            resume_id = self.job.job_id if self.job else ""
            issues, strategies = preflight(adapter, tables, self.plan, self.options, resume_id)
            issues += self._local_job_warnings(resume_id)
            errors = [i for i in issues if i.level == "error"]
            if errors:
                raise PreflightError(issues)
            if not self.options.dry_run:
                self._prepare_job()
                self.db_checkpoints = self._setup_checkpoints(adapter, issues)
                assert self.job is not None
                self.job.save()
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
        by_name = {(t.schema, t.name): t for t in tables}
        for table_plan in self.plan.tables:
            self.progress(TableProgress(table_plan.full_name, "waiting"))
        workers = max(1, min(self.options.workers, 16, len(self.plan.tables)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="mask") as pool:
            futures = [
                pool.submit(
                    self._run_table, by_name[(p.schema, p.table)], p, strategies[p.full_name]
                )
                for p in self.plan.tables
            ]
            result.tables = [f.result() for f in futures]
        result.finished = dt.datetime.now().isoformat(timespec="seconds")
        if not self.options.dry_run:
            self._finish(result)
        return result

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
        if statuses <= {"done"}:
            self.job.status = "completed"
            self.job.secret = ""  # the key is not needed any more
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
            maskers = [Masker(r, table.column(r.column), self.secret) for r in plan.rules]
            if self.options.dry_run:
                adapter = self._open()
                self._preview(adapter, table, columns, maskers, result)
            else:
                result.rows = self._mask_with_retries(table, name, strategy, columns, maskers)
        except Cancelled:
            result.status = "cancelled"
            result.rows = self.job.tables.get(name, {}).get("rows", 0) if self.job else 0
        except Exception as exc:  # one failing table must not take the application down
            log.error("masking %s failed: %s", name, _first_line(exc))
            result.status, result.error = "failed", _first_line(exc)
            result.rows = self.job.tables.get(name, {}).get("rows", 0) if self.job else 0
        finally:
            if adapter is not None:
                adapter.close()
        result.seconds = round(time.monotonic() - started, 2)
        if self.job and not self.options.dry_run:
            self._save_state(name, status=result.status, error=result.error)
        self.progress(TableProgress(name, result.status, result.rows, table.row_estimate, result.error))
        return result

    def _open(self) -> Adapter:
        adapter = create_adapter(self.config)
        adapter.connect()
        adapter.set_lock_timeout(self.options.lock_timeout_s)
        return adapter

    @staticmethod
    def _transform(maskers: list[Masker], values: tuple) -> tuple:
        return tuple(m(v) for m, v in zip(maskers, values, strict=True))

    def _preview(self, adapter, table, columns, maskers, result: TableResult) -> None:
        rows = adapter.sample_rows(table, columns, 200)
        result.status, result.rows = "preview", len(rows)
        shown = [0] * len(columns)
        for row in rows:
            new = self._transform(maskers, row)  # transform everything: surfaces bad values early
            for i, (before, after) in enumerate(zip(row, new, strict=True)):
                if before not in (None, "") and shown[i] < PREVIEW_ROWS:
                    shown[i] += 1
                    result.preview.append((columns[i], str(before)[:200], "NULL" if after is None else str(after)[:200]))

    def _mask_with_retries(self, table, name, strategy, columns, maskers) -> int:
        attempts = 0
        progress_mark = -1
        while True:
            adapter = None
            try:
                if self.cancel.is_set():
                    raise Cancelled
                adapter = self._open()
                if strategy.mode == "rowid":
                    return self._mask_by_row_id(adapter, table, name, columns, maskers)
                return self._mask_by_key(adapter, table, name, strategy, columns, maskers)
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
                self.progress(TableProgress(name, "retrying", done, table.row_estimate,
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
            c.kind == "string" and c.max_length is None for c in map(table.column, columns) if c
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
            self._save_state(name, rows=checkpoint["rows"])
            return
        # Local journal: record the intent first so that a crash around COMMIT can be resolved.
        previous = self.job.tables.get(name, {}).get("checkpoint", {})
        self._save_state(name, checkpoint={**previous, "pending": pending})
        adapter.commit()
        self._save_state(name, rows=checkpoint["rows"], checkpoint=checkpoint)

    def _resolve_pending(self, adapter, table, strategy, columns, checkpoint: dict) -> dict:
        """Did the batch that was in flight during a crash reach the database?"""
        pending = checkpoint.pop("pending", None)
        if not pending or strategy.mode == "rowid":
            return checkpoint
        rows = adapter.fetch_batch(
            table, strategy.key_columns, columns, decode_key(checkpoint.get("last_key")), pending["size"]
        )
        adapter.rollback()
        probe = pending["probe"]
        width = len(strategy.key_columns)
        if probe is None or (len(rows) > probe and row_digest(rows[probe][width:]) == pending["digest"]):
            checkpoint.update(last_key=pending["last_key"], rows=pending["rows"])
        return checkpoint

    # -- strategies -------------------------------------------------------------
    def _mask_by_key(self, adapter, table, name, strategy, columns, maskers) -> int:
        keys = strategy.key_columns
        checkpoint = self._resolve_pending(adapter, table, strategy, columns, self._load(adapter, name))
        temporary = keys == [TEMP_KEY_COLUMN]
        if not checkpoint.get("done") and checkpoint.get("keys", keys) != keys:
            raise RuntimeError(
                f"the key of this table changed since the job started (was {checkpoint['keys']}, "
                f"now {keys}): restore the old key to resume"
            )
        if not checkpoint.get("done"):
            if temporary and not adapter.has_column(table.schema, table.name, TEMP_KEY_COLUMN):
                self.progress(TableProgress(name, "running", message="adding temporary key column"))
                adapter.rollback()
                adapter.add_temp_key(table)
            last_key = decode_key(checkpoint.get("last_key"))
            done = checkpoint.get("rows", 0)
            started, start_rows = time.monotonic(), done
            width = len(keys)
            size = self._batch_size(table, columns)
            while True:
                if self.cancel.is_set():
                    raise Cancelled
                batch = adapter.fetch_batch(table, keys, columns, last_key, size)
                if not batch:
                    break
                updates, probe, digest = [], None, ""
                for index, row in enumerate(batch):
                    old = row[width:]
                    new = self._transform(maskers, old)
                    if new != old:
                        updates.append((row[:width], new))
                        probe, digest = index, row_digest(new)
                adapter.update_batch(table, keys, columns, updates)
                last_key = batch[-1][:width]
                done += len(batch)
                checkpoint = {"last_key": encode_key(last_key), "rows": done, "done": False, "keys": keys}
                pending = {"last_key": checkpoint["last_key"], "rows": done, "size": len(batch),
                           "probe": probe, "digest": digest}
                self._commit(adapter, name, checkpoint, pending)
                elapsed = time.monotonic() - started
                self.progress(TableProgress(
                    name, "running", done, max(table.row_estimate, done),
                    rows_per_second=(done - start_rows) / elapsed if elapsed else 0.0,
                ))
                if self.options.pause_ms:
                    self.cancel.wait(self.options.pause_ms / 1000)
            checkpoint = {"last_key": encode_key(last_key), "rows": done, "done": True}
            self._commit(adapter, name, checkpoint, {"last_key": checkpoint["last_key"], "rows": done,
                                                     "size": 0, "probe": None, "digest": ""})
        if temporary and adapter.has_column(table.schema, table.name, TEMP_KEY_COLUMN):
            adapter.rollback()
            adapter.drop_temp_key(table)
        return checkpoint.get("rows", 0)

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
                new = self._transform(maskers, old)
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
