"""Catch everything that would fail half way through a job before anything is written."""

from __future__ import annotations

from dataclasses import dataclass, field

from dbmasker.db.base import TEMP_KEY_COLUMN, Adapter
from dbmasker.engine.split import table_of
from dbmasker.errors import safe_error
from dbmasker.masking.methods import METHODS, Masker, MaskingError
from dbmasker.models import JobOptions, MaskPlan, Table, TablePlan


@dataclass
class Issue:
    level: str  # error | warning
    table: str
    message: str
    kind: str = ""  # target | safety | plan | coverage: decides the exit code
    group: str = ""  # where the validation page lists it, see validation.py

    def __str__(self) -> str:
        return f"[{self.level.upper()}] {self.table}: {self.message}"


@dataclass
class Strategy:
    mode: str  # key | rowid | tempkey
    key_columns: list[str] = field(default_factory=list)

    def describe(self) -> str:
        if self.mode == "key":
            return f"batches by ({', '.join(self.key_columns)}), resumable"
        if self.mode == "rowid":
            return "no unique key: one transaction streamed by row id"
        return "temporary identity column (added, then dropped), resumable"


def choose_strategy(
    adapter: Adapter, table: Table, masked: set[str], allow_temp_key: bool
) -> Strategy | None:
    candidates = []
    for key in table.unique_keys:
        columns = [table.column(name) for name in key.columns]
        if any(c is None or c.nullable or c.kind not in adapter.key_kinds for c in columns):
            continue
        if masked & set(key.columns):
            continue
        is_temp = key.columns == [TEMP_KEY_COLUMN]
        candidates.append((not is_temp, not key.primary, len(key.columns), key.name, key.columns))
    if candidates:
        return Strategy("key", list(min(candidates)[-1]))
    if adapter.supports_row_id_stream:
        return Strategy("rowid")
    if adapter.supports_temp_key and allow_temp_key:
        return Strategy("tempkey", [TEMP_KEY_COLUMN])
    return None


def _check_table(
    adapter: Adapter, table: Table, plan: TablePlan, options: JobOptions, issues: list[Issue],
    linked: set,
) -> Strategy | None:
    name = plan.full_name

    def error(message: str, group: str = "type") -> None:
        issues.append(Issue("error", name, message, group=group))

    def warn(message: str, group: str = "type") -> None:
        issues.append(Issue("warning", name, message, group=group))

    masked = {r.column for r in plan.rules}
    fk_columns = {c for fk in table.foreign_keys for c in fk.columns}
    for rule in plan.rules:
        column = table.column(rule.column)
        if column is None:
            error(f"column {rule.column} no longer exists")
            continue
        if rule.method not in METHODS:
            error(f"{rule.column}: unknown method {rule.method}")
            continue
        method = METHODS[rule.method]
        if column.generated:
            error(f"{rule.column}: generated/identity columns cannot be updated")
        if column.kind not in method.kinds:
            error(f"{rule.column}: '{method.label}' does not apply to type {column.data_type}")
            continue
        if rule.method == "nullify" and not column.nullable:
            error(f"{rule.column}: column is NOT NULL, choose another method", "not_null")
        try:
            masker = Masker(rule, column, b"preflight")
            if rule.method == "fixed":
                masker("x")
        except (MaskingError, ValueError, OSError) as exc:
            error(f"{rule.column}: {safe_error(exc)}", "length")
        if column.max_length is not None and column.max_length < 8 and method.unique_safe is False:
            if rule.method in ("first_name", "last_name", "full_name", "city", "address", "company"):
                warn(f"{rule.column}: only {column.max_length} characters, values will be truncated", "length")
        handled = (table.schema, table.name, rule.column) in linked
        if rule.column in table.referenced_columns and not handled:
            error(f"{rule.column}: referenced by a foreign key, updating it would break the constraint "
                  "(turn on foreign key masking, or mask a different column)", "foreign_key")
        if rule.column in fk_columns and not handled:
            error(f"{rule.column}: is a foreign key column, masking it would break the reference "
                  "(turn on foreign key masking)", "foreign_key")
        for key in table.unique_keys:
            if rule.column not in key.columns:
                continue
            risky = not method.unique_safe
            if rule.method == "nullify":
                risky = adapter.engine == "mssql"
            if risky and len(key.columns) == 1:
                error(f"{rule.column}: unique index {key.name} would be violated by '{method.label}', "
                      "use Format preserving, Keyed hash or Fake email", "unique")
            elif len(key.columns) > 1 or rule.method != "nullify":
                warn(f"{rule.column}: part of unique index {key.name}, a collision check runs before anything "
                     "is written", "unique")
    for index in table.special_indexes:
        if not index.columns or masked & set(index.columns):
            error(f"unique index {index.name} ({index.reason}) cannot be evaluated before masking: drop it on the "
                  "copy, or leave its columns out", "unique")
    if table.triggers:
        warn(f"UPDATE triggers will fire and may copy original values: {', '.join(table.triggers)}", "triggers")
    if table.temporal:
        warn("system-versioned table: history keeps the original values (turn versioning off first)", "temporal")

    strategy = choose_strategy(adapter, table, masked, options.allow_temp_key)
    if strategy is None:
        error("no usable unique key. Add a primary key or allow a temporary key column", "primary_key")
    elif strategy.mode == "rowid" and table.row_estimate > 5_000_000:
        warn(f"about {table.row_estimate:,} rows in a single transaction: size undo/WAL space accordingly "
             "or add a primary key for batched, resumable masking", "primary_key")
    elif strategy.mode == "tempkey":
        warn("a temporary column will be added: this rewrites the table and needs ALTER privilege", "primary_key")
    return strategy


def preflight(
    adapter: Adapter, tables: list[Table], plan: MaskPlan, options: JobOptions, job_id: str = "",
    linked: set | None = None,
) -> tuple[list[Issue], dict[str, Strategy]]:
    issues: list[Issue] = []
    strategies: dict[str, Strategy] = {}
    by_name = {(t.schema, t.name): t for t in tables}
    if not plan.rule_count():
        issues.append(Issue("error", "-", "the masking plan is empty"))
    try:
        pending = adapter.pending_checkpoints()
    except Exception as exc:
        issues.append(Issue("warning", "-", f"checkpoint table is not readable by this user: {safe_error(exc)}",
                            group="checkpoint"))
        adapter.rollback()
        pending = []
    planned = {t.full_name for t in plan.tables}
    unfinished = sorted({(table_of(name), other) for other, name, state in pending
                         if other != job_id and '"done": false' in state})
    for table_name, other_job in unfinished:
        if table_name in planned:
            issues.append(Issue("error", table_name,
                                f"unfinished job {other_job} exists: resume it or discard it first",
                                group="recovery"))
    for table_plan in plan.tables:
        table = by_name.get((table_plan.schema, table_plan.table))
        if table is None:
            issues.append(Issue("error", table_plan.full_name, "table not found or not accessible"))
            continue
        strategy = _check_table(adapter, table, table_plan, options, issues, linked or set())
        if strategy:
            strategies[table_plan.full_name] = strategy
    adapter.rollback()
    return issues, strategies
