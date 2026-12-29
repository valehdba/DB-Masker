"""Executes a masking plan: bounded memory, commit per batch, resumable after any failure."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from dbmasker.db import create_adapter
from dbmasker.db.base import TEMP_KEY_COLUMN, Adapter
from dbmasker.db.checks import Identity
from dbmasker.detect.coverage import Readiness, assess, table_fingerprint
from dbmasker.detect.rules import BY_ID
from dbmasker.engine import history, mapping
from dbmasker.engine.approval import check_evidence
from dbmasker.engine.copies import find_copies
from dbmasker.engine.evidence import ColumnSums, EvidenceFile, KeyCheck
from dbmasker.engine.helpers import Helpers, transform
from dbmasker.engine.preflight import Issue, Strategy, preflight
from dbmasker.engine.relations import Relations, expand
from dbmasker.engine.release import Release, decide
from dbmasker.engine.split import claim_name, find_bounds, range_name, table_of
from dbmasker.engine.state import JobState, decode_key, encode_key, row_digest
from dbmasker.engine.targets import Target, match_target, settle
from dbmasker.engine.validation import Validation, build
from dbmasker.engine.verify import (
    Check,
    document_parts,
    sample_digests,
    verify_column,
    verify_expected,
    verify_reference,
    whole,
)
from dbmasker.errors import (
    EXIT_COVERAGE,
    EXIT_POLICY,
    EXIT_RUNTIME,
    EXIT_TARGET,
    EXIT_VERIFICATION,
    PolicyError,
    SafeError,
    TargetError,
    safe_error,
)
from dbmasker.masking.methods import Masker, MaskingError
from dbmasker.models import Column, ConnectionConfig, ForeignKeyRef, JobOptions, MaskPlan, Table, TablePlan

log = logging.getLogger("dbmasker.run")

SYSTEM_SCHEMAS = {"SYS", "SYSTEM"}
PREVIEW_ROWS = 5


class PreflightError(SafeError):
    """Refused before anything was written."""

    def __init__(self, issues: list[Issue]) -> None:
        super().__init__("\n".join(str(i) for i in issues))
        self.issues = issues
        kinds = {i.kind for i in issues if i.level == "error"}
        self.exit_code = next((code for kind, code in (
            ("target", EXIT_TARGET), ("safety", EXIT_TARGET), ("plan", EXIT_POLICY), ("coverage", EXIT_COVERAGE),
        ) if kind in kinds), EXIT_RUNTIME)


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
    part: str = ""  # key range of a table shared by several workers
    worker: str = ""
    retries: int = 0
    batch_ms: float = 0.0
    checkpoint: str = ""  # time of the last durable batch
    part_rows: int = 0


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
    verification: str = "not run"  # not run | sampled | strict
    preview_note: str = ""
    #: What the reports say about target, scope, policy and open fields. Holds no data values.
    context: dict = field(default_factory=dict)
    release: Release = field(default_factory=Release)

    @property
    def verified(self) -> bool:
        """No check failed. Says nothing when ``verification`` is "not run"."""
        return not any(c.status == "fail" for c in self.checks)

    @property
    def exit_code(self) -> int:
        if self.constraint_error or any(t.status not in ("done", "preview") for t in self.tables):
            return EXIT_RUNTIME
        return 0 if self.verified else EXIT_VERIFICATION

    @property
    def ok(self) -> bool:
        return (all(t.status in ("done", "preview") for t in self.tables)
                and self.verified and not self.constraint_error)


def derive_secret(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


#: Results that hold nothing of the original value; anything else is previewed as a shape.
_SYNTHETIC = {"nullify", "fixed", "hash", "email", "first_name", "last_name", "full_name", "city", "address",
              "company", "custom_list", "tckn", "random_number", "msisdn", "phone", "check_id", "format_preserving",
              "credit_card", "iban"}
#: Methods that refuse some values: found out before the first write, not half way.
_CAN_REFUSE = {"msisdn", "check_id", "document"}


def _shape(value: Any) -> str:
    """What a value looks like, without what it says."""
    text = re.sub(r"\d", "9", re.sub(r"[^\W\d_]", "x", str(value)))
    return text if len(text) <= 60 else f"{text[:60]}... ({len(text)} characters)"


def discard_job(config: ConnectionConfig, job: JobState) -> None:
    """Forget an unfinished job, on its own database only. The tables stay as they are."""
    with create_adapter(config) as adapter:
        identity = adapter.identity()
        adapter.rollback()
        if job.target:
            same = job.target.get("fields") == identity.fields
        else:
            here = config.public_dict()
            same = all(job.connection.get(k) == here.get(k) for k in ("engine", "host", "port", "database", "dsn"))
        if not same:
            raise TargetError("this job belongs to another database")
        match_target(identity)
        if any(name == job.job_id for name, _, _ in adapter.pending_checkpoints()):
            adapter.delete_checkpoints(job.job_id)
        adapter.rollback()
    job.delete()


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
        self.source_plan = plan  # as approved: linked columns are added to a copy
        self.plan = replace(plan, tables=[t for t in plan.tables if t.rules])
        self.options = options
        self.passphrase = passphrase
        self.job = resume
        self.progress = progress or (lambda p: None)
        self.cancel = cancel or threading.Event()
        self.secret = b""  # recovers this job
        self.mask_key = b""  # decides the masked values; differs from ``secret`` with a shared mapping
        self.profile: mapping.MappingProfile | None = None
        self.target: Target | None = None
        self.identity: Identity | None = None
        self.readiness: Readiness | None = None
        self.accepted: list = []
        self.capability_results: list = []
        self.row_estimate = 0
        self.rights: tuple[int | None, int] = (None, 0)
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
            job = JobState(
                job_id=JobState.new_id(),
                created=dt.datetime.now().isoformat(timespec="seconds"),
                connection=self.config.public_dict(),
                plan=self.plan.to_dict(),
                options=asdict(self.options),
                prepared=False,
            )
            if self.passphrase:
                salt = secrets.token_bytes(16)
                self.secret = derive_secret(self.passphrase, salt)
                job.passphrase_salt = salt.hex()
                job.secret_check = hashlib.sha256(self.secret).hexdigest()[:16]
            else:
                self.secret = secrets.token_bytes(32)
                job.keep_secret(self.secret)  # refuses when this computer has no secure place for it
            self.job = job
        else:
            if self.job.passphrase_salt:
                if not self.passphrase:
                    raise PolicyError("This job was started with a passphrase: enter it to resume.")
                self.secret = derive_secret(self.passphrase, bytes.fromhex(self.job.passphrase_salt))
                if hashlib.sha256(self.secret).hexdigest()[:16] != self.job.secret_check:
                    raise PolicyError("Wrong passphrase for this job.")
            else:
                secret = self.job.read_secret()
                if secret is None:
                    raise PolicyError("the key of this job is not in the credential store of this computer: "
                                      "resume it where it was started, or restore the copy")
                self.secret = secret
                self.job.migrate_secret()
            self.job.status = "running"
        self.job.unlock(self.secret)
        self._load_mapping()

    def _load_mapping(self) -> None:
        """Pin the shared profile for the whole job. There is no fallback to a key of its own."""
        pinned = self.job.profile if self.job else {}
        if not self.options.mapping_profile:
            if pinned:
                raise PolicyError("this job uses a shared mapping profile, which is missing from its options")
            self.mask_key = self.secret
            return
        profile = mapping.load(self.options.mapping_profile)
        if pinned and pinned != profile.reference():
            raise PolicyError(f"mapping profile '{pinned.get('name')}' version {pinned.get('version')} changed since "
                              "this job started: put the original file back to resume")
        self.mask_key = mapping.derive(profile)
        self.profile = profile
        if self.job is not None:
            self.job.profile = profile.reference()

    def _masker(self, table: Table, rule: Any) -> Masker:
        contract = self.profile.contract() if self.profile else None
        return Masker(rule, self._column(table, rule.column), self.mask_key, contract)

    # -- the target ------------------------------------------------------------
    def _connect(self) -> Adapter:
        """A session on the approved database. Checked each time: a reconnect may end up elsewhere."""
        adapter = create_adapter(self.config)
        adapter.connect()
        try:
            if self.target is not None:
                self._recheck(adapter)
        except BaseException:
            adapter.close()
            raise
        return adapter

    def _recheck(self, adapter: Adapter) -> None:
        assert self.identity is not None and self.target is not None
        now = adapter.identity()
        if now.fields != self.identity.fields:
            raise TargetError("a new connection reached another database: nothing is written there")
        if match_target(now).alias != self.target.alias:
            raise TargetError("the approval of this target changed while the job was running")

    def _authorize(self, adapter: Adapter) -> None:
        """Identity first: before this succeeds no statement that changes anything is sent."""
        try:
            self.identity = adapter.identity()
            self.target = match_target(self.identity)
        except TargetError as exc:
            raise PreflightError([Issue("error", "-", str(exc), "target")]) from None
        except Exception as exc:
            raise PreflightError([Issue("error", "-", "the identity of this server cannot be established: "
                                                      f"{safe_error(exc)}", "target")]) from None
        finally:
            adapter.rollback()
        saved = self.job.target if self.job else {}
        if saved and saved.get("fields") != self.identity.fields:
            raise PreflightError([Issue("error", "-", "this job belongs to another database", "target")])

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
            if not self.options.dry_run:
                self._authorize(adapter)
            tables, relations, issues, strategies = self._check(adapter, resume_id)
            if any(i.level == "error" for i in issues):
                raise PreflightError(issues)
            by_name = {(t.schema, t.name): t for t in tables}
            if self.options.dry_run:
                self.secret = secrets.token_bytes(32)
                self._load_mapping()
            else:
                try:
                    self._prepare(adapter, by_name, relations, issues, strategies)
                except (Cancelled, PreflightError, MaskingError) as exc:
                    if self.job is not None and not self.job.prepared:
                        self._abandon(adapter)
                    if isinstance(exc, Cancelled):
                        exc = PreflightError(
                            [*issues, Issue("error", "-", "stopped before anything was changed")])
                    elif isinstance(exc, MaskingError):
                        exc = PreflightError([*issues, Issue("error", "-", str(exc))])
                    raise exc from None
            advice = adapter.post_mask_advice()
        finally:
            adapter.close()

        result = JobResult(
            job_id=self.job.job_id if self.job else "dry-run",
            dry_run=self.options.dry_run,
            started=dt.datetime.now().isoformat(timespec="seconds"),
            issues=issues,
            advice=advice,
            context=self._context(),
        )
        if self.options.dry_run and self.profile is None:
            result.preview_note = ("Illustrative: a job without a shared mapping profile uses a key of its own, so "
                                   "the masked values will differ from this preview.")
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
                if self.options.verify or self.options.strict_verify:
                    self._verify(by_name, result)
            elif self.job.constraints:
                result.restore_script = str(self.job.restore_script)
                result.issues.append(Issue("warning", "-", "foreign keys stay suspended until the job is "
                                                           "resumed and completes"))
        result.release = decide(result, self.readiness, self._critical(),
                                self.options.verify or self.options.strict_verify,
                                self.options.strict_verify)
        if not self.options.dry_run:
            self._finish(result)
        result.finished = dt.datetime.now().isoformat(timespec="seconds")
        history.record_job(result, self.config.label())
        return result

    def _prepare(self, adapter: Adapter, by_name: dict, relations: Relations | None, issues: list[Issue],
                 strategies: dict[str, Strategy]) -> None:
        """Everything up to the first change. A new job leaves nothing behind when this fails."""
        resumed = self.job is not None
        self._prepare_job()
        assert self.job is not None and self.identity is not None and self.target is not None
        if self.profile is not None:
            problems = mapping.check_plan(self.profile, self.plan, by_name, self.target.alias)
            if problems:
                raise PreflightError([*issues, *(Issue("error", t, m, "plan") for t, m in problems)])
        if not resumed:
            self.job.target = {"alias": self.target.alias, "fields": self.identity.fields}
            self.job.schema = {p.full_name: table_fingerprint(by_name[(p.schema, p.table)]) for p in self.plan.tables}
            if relations is not None:
                self.job.shapes = [[*node, asdict(c)] for node, c in self.shapes.items()]
                self._record_constraints(adapter, relations.constraints)
            self.job.save()
        self.db_checkpoints = self._setup_checkpoints(adapter, issues)
        if self.db_checkpoints:
            self._claim(adapter, issues)
        self.job.save()
        if not self.job.prepared:
            self.helpers = Helpers(self._all_maskers(by_name), self.workers)
            try:
                self._inspect(by_name, issues, strategies)
            finally:
                self.helpers.close()
        if self.options.verify:
            self._sample_originals(by_name, strategies)
        first = not self.job.prepared
        self.job.prepared = True
        self.job.save()
        self._suspend(adapter, issues, new_job=first)

    def _abandon(self, adapter: Adapter) -> None:
        """Nothing was changed: forget the job, so that it does not block the next one."""
        assert self.job is not None
        adapter.rollback()
        try:
            if self.db_checkpoints:
                adapter.delete_checkpoints(self.job.job_id)
        except Exception as exc:
            log.warning("could not remove the claims of job %s: %s", self.job.job_id, safe_error(exc))
        self.job.delete()

    def _claim(self, adapter: Adapter, issues: list[Issue]) -> None:
        """Take the tables, visibly for other computers, then make sure that nobody else did."""
        assert self.job is not None
        names = {p.full_name for p in self.plan.tables}
        for name in sorted(names):
            adapter.save_checkpoint(self.job.job_id, claim_name(name), json.dumps({"rows": 0, "done": False}))
        adapter.commit()
        others = sorted({(table_of(name), job) for job, name, state in adapter.pending_checkpoints()
                         if job != self.job.job_id and '"done": false' in state and table_of(name) in names})
        adapter.rollback()
        if others:
            raise PreflightError([*issues, *(Issue("error", table, f"job {job} is working on this table")
                                             for table, job in others)])

    def _critical(self) -> set[tuple[str, str]]:
        """Planned columns that need strict evidence before the copy can be released."""
        return {(t.full_name, r.column) for t in self.plan.tables for r in t.rules
                if (BY_ID[r.category].sensitivity if r.category in BY_ID else "high") in ("critical", "high")}

    def _context(self) -> dict:
        manifest = self.source_plan.manifest
        found = {
            "target": self.target.alias if self.target else "", "server": self.identity.version if self.identity else "",
            "plan_version": self.source_plan.version, "scan_id": manifest.get("scan_id", ""),
            "scope": manifest.get("schemas") or "all visible schemas",
            "discovery_profile": manifest.get("profile") or "general", "sampling": manifest.get("mode", ""),
            "tables_scanned": len(manifest.get("tables", [])), "tables_planned": len(self.plan.tables),
            "columns_planned": self.plan.rule_count(), "exclusions": self.source_plan.exclusions,
            "mapping": self.profile.reference() if self.profile else "isolated: a key for this job only",
            "accepted_risks": [f"{c.table or 'database'}: {c.check}: {c.reason}" for c in self.accepted],
        }
        if self.readiness is not None:
            found["unresolved"] = [*self.readiness.coverage, *self.readiness.decisions, *self.readiness.unresolved]
            found["below_threshold"] = self.readiness.below_threshold
        return found

    def validate(self) -> tuple[list[Issue], dict[str, Strategy]]:
        """Everything that can be checked without writing."""
        with create_adapter(self.config) as adapter:
            issues: list[Issue] = []
            try:
                self._authorize(adapter)
            except PreflightError as exc:
                issues += exc.issues
            _, _, found, strategies = self._check(adapter, "")
        return [*issues, *found], strategies

    def inspect(self) -> Validation:
        """``validate`` with everything that was checked, for people."""
        return build(self, *self.validate())

    def _check(
        self, adapter: Adapter, resume_id: str
    ) -> tuple[list[Table], Relations | None, list[Issue], dict[str, Strategy]]:
        tables, relations = self._analyse(adapter)
        issues, strategies = preflight(
            adapter, tables, self.plan, self.options, resume_id, set(self.shapes)
        )
        strict = not self.options.dry_run  # a dry run writes nothing: it reports what would stop the job
        issues += self._local_job_conflicts(resume_id)
        issues += self._evidence_issues(adapter, tables, strict)
        issues += self._safety_issues(adapter, tables, strict)
        issues += [Issue("warning", table, message, group="copies")
                   for table, message in find_copies(adapter, self.plan)]
        if relations is not None:
            issues += [Issue("error", t, m, group="foreign_key") for t, m in relations.errors]
            issues += [Issue("warning", t, m, group="foreign_key") for t, m in relations.warnings]
        return tables, relations, issues, strategies

    def _evidence_issues(self, adapter: Adapter, tables: list[Table], strict: bool) -> list[Issue]:
        level = "error" if strict else "warning"
        if self.job is not None:  # resumed: the plan was approved when the job started
            self.readiness = assess(self.source_plan) if self.source_plan.manifest else None
            if not self.job.schema:
                return [Issue("warning", "-", "this job was started by an older version: its tables cannot be "
                                              "compared with their state at the start")]
            now = {t.full_name: table_fingerprint(t) for t in tables}
            return [Issue("error", name, "its columns changed since the job started: put them back to resume", "plan")
                    for name, mark in self.job.schema.items() if now.get(name) != mark]
        if self.identity is None:
            try:
                self.identity = adapter.identity()
            except Exception:  # only a preview gets here
                self.identity = Identity(adapter.engine)
            adapter.rollback()
        scope = self.source_plan.manifest.get("schemas") or None
        wanted = {t.schema for t in self.source_plan.tables}
        inside = tables if scope and set(scope) == {t.schema for t in tables} == wanted else adapter.list_tables(scope)
        problems, self.readiness = check_evidence(
            self.source_plan, self.identity, self.target, inside, self.passphrase)
        scanned = {(t["schema"], t["table"]) for t in self.source_plan.manifest.get("tables", [])}
        if self.source_plan.manifest:
            problems += [("coverage", p.full_name, "is linked to the plan but was not scanned: include its schema")
                         for p in self.plan.tables if (p.schema, p.table) not in scanned]
        return [Issue(level, table, message, kind) for kind, table, message in problems]

    def _safety_issues(self, adapter: Adapter, tables: list[Table], strict: bool) -> list[Issue]:
        by_name = {(t.schema, t.name): t for t in tables}
        items = [(by_name[(p.schema, p.table)], [r.column for r in p.rules])
                 for p in self.plan.tables if (p.schema, p.table) in by_name]
        self.capability_results = adapter.capabilities(items)
        self.row_estimate = sum(t.row_estimate for t, _ in items)
        try:
            self.rights = adapter.update_rights([t for t, _ in items])
        except Exception as exc:  # only shown: a missing privilege still fails before the first commit
            log.info("update rights are not readable: %s", safe_error(exc))
            adapter.rollback()
        unresolved, self.accepted = settle(self.capability_results, self.target)
        level = "error" if strict else "warning"
        found = [Issue(level, c.table or "-", f"{c.check}: {c.reason}"
                       + (" (can be accepted in the target approval)" if c.acknowledgeable else ""), "safety")
                 for c in unresolved]
        return found + [Issue("warning", c.table or "-", f"{c.check}: accepted by the approval of target "
                                                         f"'{self.target.alias if self.target else ''}': {c.reason}")
                        for c in self.accepted]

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
            records.append({"fk": asdict(fk), "suspend": suspend, "restore": restore,
                            "state": adapter.constraint_state(fk)})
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
                    self._abandon(adapter)
                    self.job.restore_script.unlink(missing_ok=True)
            raise PreflightError(
                [Issue("error", "-", f"could not suspend a foreign key: {safe_error(exc)}")]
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
                state = adapter.constraint_state(fk)
                adapter.rollback()
                if "state" in record and state != record["state"]:
                    failures.append(f"{fk.schema}.{fk.table} {fk.name}: is {state}, was {record['state']}")
            except Exception as exc:
                adapter.rollback()
                failures.append(f"{fk.schema}.{fk.table} {fk.name}: {safe_error(exc)}")
        return failures

    def _restore(self, result: JobResult) -> None:
        assert self.job is not None
        if not any(r["restore"] for r in self.job.constraints):
            return
        try:
            with self._connect() as adapter:
                failures = self._restore_constraints(adapter)
        except Exception as exc:
            failures = [safe_error(exc)]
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

    def _inspect(self, by_name: dict, issues: list[Issue], strategies: dict[str, Strategy]) -> None:
        """Read the tables completely, once, where a problem could otherwise appear half way."""
        assert self.job is not None
        expected: dict[str, dict] = {}
        errors: list[Issue] = []
        for plan in self.plan.tables:
            table = by_name[(plan.schema, plan.table)]
            masked = {r.column for r in plan.rules}
            keys = [k for k in table.unique_keys if masked & set(k.columns)]
            risky = self.profile is not None or any(r.method in _CAN_REFUSE for r in plan.rules)
            if keys or risky or self.options.strict_verify:
                self.progress(TableProgress(plan.full_name, "waiting", message="checking every row before the first change"))
                record, found = self._inspect_table(table, plan, strategies[plan.full_name], keys)
                expected[plan.full_name] = record
                errors += found
        if errors:
            raise PreflightError([*issues, *errors])
        if self.options.strict_verify:
            EvidenceFile(self.job.evidence_path).save(expected, self.secret)

    def _inspect_table(self, table: Table, plan: TablePlan, strategy: Strategy, keys: list) -> tuple[dict, list[Issue]]:
        columns = [r.column for r in plan.rules]
        maskers = [self._masker(table, r) for r in plan.rules]
        stable = strategy.key_columns if strategy.mode == "key" else []
        needed = [*stable, *columns]
        needed += [c for c in dict.fromkeys(c for k in keys for c in k.columns) if c not in needed]
        place = {name: i for i, name in enumerate(needed)}
        width = len(stable)
        sums = ColumnSums(self.secret, plan.full_name, columns, [r.method == "document" for r in plan.rules])
        checks = [KeyCheck(k, [table.column(c) for c in k.columns], self.config.engine, self.secret) for k in keys]
        if table.row_estimate >= self.options.split_rows > 0:
            self.helpers.start()
        errors: list[Issue] = []
        with self._connect() as adapter:
            for rows in adapter.stream_columns(table, needed, 1000):
                self._stop_if_cancelled()
                old = [row[width:width + len(columns)] for row in rows]
                try:
                    new = self.helpers.mask(plan.full_name, maskers, old)
                except MaskingError as exc:
                    errors.append(Issue("error", plan.full_name, str(exc)))
                    break
                if self.options.strict_verify:
                    for row, values in zip(rows, new, strict=True):
                        sums.add(row[:width], values)
                for check in checks:
                    pairs = []
                    for row, values in zip(rows, new, strict=True):
                        after = [*row[:width], *values, *row[width + len(columns):]]
                        pairs.append(([row[place[c]] for c in check.key.columns],
                                      [after[place[c]] for c in check.key.columns]))
                    check.add(pairs)
            adapter.rollback()
        for check in checks:
            duplicates, passing = check.close()
            if duplicates or passing:
                what = (f"{duplicates} masked keys would be equal" if duplicates
                        else f"{passing} new keys already belong to other rows")
                kinds = {c.kind for n in check.key.columns if (c := table.column(n)) is not None}
                remedy = ("Use Keyed hash or Fake email" if kinds == {"string"} else
                          "Numbers have no room for other values here: exclude an internal key with a reason")
                errors.append(Issue("error", plan.full_name, (
                    f"unique index {check.key.name} ({', '.join(check.key.columns)}): {what}, violating the unique "
                    f"constraint. {remedy}"), group="unique"))
        return sums.to_dict(stable), errors

    def _sample_originals(self, by_name: dict, strategies: dict[str, Strategy]) -> None:
        """Fingerprint some originals of each table that has not been written to yet."""
        assert self.job is not None
        with self._connect() as adapter:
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
            r.column: document_parts(self._masker(table, r))
            for r in plan.rules if r.method == "document"
        }

    def _verify(self, by_name: dict, result: JobResult) -> None:
        assert self.job is not None
        strict = self.options.strict_verify
        result.verification = "strict" if strict else "sampled"
        expected = EvidenceFile(self.job.evidence_path).load(self.secret) if strict else None
        try:
            with self._connect() as adapter:
                for plan in self.plan.tables:
                    table = by_name[(plan.schema, plan.table)]
                    if strict:
                        self.progress(TableProgress(plan.full_name, "verifying", message="comparing every row"))
                        result.checks += verify_expected(
                            adapter, table, (expected or {}).get(plan.full_name), [r.column for r in plan.rules],
                            [r.method == "document" for r in plan.rules], self.secret, self._stop_if_cancelled)
                    if not self.options.verify:
                        continue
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
            result.checks.append(Check("-", "-", "verification", "fail", "cancelled: the result is unverified"))
        except Exception as exc:  # the data is masked: report that it could not be proven
            log.error("verification failed: %s", safe_error(exc))
            result.checks.append(Check("-", "-", "verification", "fail", f"did not finish: {safe_error(exc)}"))

    def _local_job_conflicts(self, current_job: str) -> list[Issue]:
        """Unfinished jobs without a checkpoint table are only visible on this computer."""
        here = self.config.public_dict()
        planned = {t.full_name for t in self.plan.tables}
        found = []
        for job in JobState.unfinished():
            if job.target and self.identity is not None and self.identity.fields:
                same = job.target.get("fields") == self.identity.fields
            else:
                same = all(job.connection.get(k) == here.get(k) for k in ("engine", "host", "port", "database", "dsn"))
            touched = planned & {f"{t['schema']}.{t['table']}" for t in job.plan.get("tables", [])}
            if job.job_id != current_job and same and touched and job.prepared:
                found.append(Issue("error" if not self.options.dry_run else "warning", ", ".join(sorted(touched)),
                                   f"unfinished job {job.job_id} works on these tables: resume or discard it first",
                                   group="recovery"))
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
            log.warning("checkpoint table unavailable: %s", safe_error(exc))
            usable = False
        if previous is not None:
            if previous and not usable:
                raise PolicyError("The checkpoint table used by this job is not accessible any more.")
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
            self.job.forget()  # key and evidence are not needed any more
            self.job.samples = {}
            for entry in self.job.tables.values():
                entry.pop("ranges", None)
            if self.db_checkpoints:
                try:
                    with self._connect() as adapter:
                        adapter.delete_checkpoints(self.job.job_id)
                except Exception as exc:
                    log.warning("could not clean checkpoints: %s", safe_error(exc))
        else:
            self.job.status = "cancelled" if "cancelled" in statuses else "failed"
        self.job.release = asdict(result.release)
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
            maskers = [self._masker(table, r) for r in plan.rules]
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
            log.error("masking %s failed: %s", name, safe_error(exc))
            result.status, result.error = "failed", safe_error(exc)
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
                found[plan.full_name] = [self._masker(table, r) for r in plan.rules]
            except Exception as exc:  # reported by the table itself
                log.debug("no helpers for %s: %s", plan.full_name, type(exc).__name__)
        return found

    def _open(self) -> Adapter:
        adapter = self._connect()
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
                    shows = self.options.preview_originals
                    old = str(before)[:200] if shows else _shape(before)
                    new_text = "NULL" if after is None else (
                        str(after)[:200] if shows or maskers[i].method.id in _SYNTHETIC else _shape(after))
                    result.preview.append((columns[i], old, new_text))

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

        def report(part: str = "", part_rows: int = 0, batch_ms: float = 0.0) -> None:
            done, elapsed = self._rows(name), time.monotonic() - started
            self.progress(TableProgress(
                name, "running", done, max(table.row_estimate, done),
                f"{len(finished)} of {total} ranges done" if bounds else "",
                (done - before) / elapsed if elapsed else 0.0, part.removeprefix(name).strip(":"),
                threading.current_thread().name, 0, batch_ms, dt.datetime.now().strftime("%H:%M:%S"), part_rows,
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
                raise PolicyError(self._key_changed(entry.get("keys"), keys))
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
                log.warning("%s: %s; retry %d in %ds", name, safe_error(exc), attempts, delay)
                self.progress(TableProgress(table.full_name, "retrying", self._rows(table.full_name),
                                            table.row_estimate,
                                            f"{safe_error(exc)} (retry {attempts} in {delay}s)",
                                            worker=threading.current_thread().name, retries=attempts))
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
            raise PolicyError(self._key_changed(checkpoint["keys"], keys))
        checkpoint = self._resolve_pending(adapter, table, keys, columns, checkpoint, lower, upper)
        last_key = decode_key(checkpoint.get("last_key")) or lower
        done = checkpoint.get("rows", 0)
        width = len(keys)
        size = self._batch_size(table, columns)
        while True:
            if self.cancel.is_set() or stop.is_set():
                raise Cancelled
            began = time.monotonic()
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
            report(name, done, (time.monotonic() - began) * 1000)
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
