"""What a scan looked at, what it could not look at, and whether that is good enough to act on."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from dbmasker.db.base import TEMP_KEY_COLUMN
from dbmasker.models import MaskPlan, Table

#: Column states. ``sampled`` never means that the unsampled rows are clean.
SAMPLED, INSPECTED, EMPTY, ALL_NULL = "sampled", "inspected", "empty", "all NULL"
METADATA, GENERATED, UNSUPPORTED, IRRELEVANT = "metadata only", "generated", "unsupported type", "not text or number"
LIMITED, FAILED, EXCLUDED, CANCELLED = "limit reached", "failed", "excluded", "cancelled"
LEFT_OUT = "not scanned"
#: Table states that leave something unknown.
_OPEN = (FAILED, CANCELLED, "denied", "rows hidden", "missing")


@dataclass
class ColumnCoverage:
    name: str
    data_type: str
    status: str
    values: int = 0
    detail: str = ""
    longest: int = 0  # characters, where text was measured


@dataclass
class TableCoverage:
    schema: str
    table: str
    status: str  # sampled | inspected | empty | metadata only | failed | denied | rows hidden | missing | ...
    rows_examined: int = 0
    row_estimate: int = 0
    method: str = ""  # how the rows were chosen
    detail: str = ""
    fingerprint: str = ""
    columns: list[ColumnCoverage] = field(default_factory=list)


def table_fingerprint(table: Table) -> str:
    """Changes with any column definition. This tool's own temporary key does not count."""
    text = json.dumps([[c.name, c.data_type, c.nullable] for c in table.columns if c.name != TEMP_KEY_COLUMN])
    return hashlib.sha256(text.encode()).hexdigest()[:32]


@dataclass
class Manifest:
    scan_id: str = ""
    created: str = ""
    tool: str = ""
    schemas: list[str] = field(default_factory=list)  # empty: everything this account can see
    inventory: list[str] = field(default_factory=list)
    profile: str = ""
    mode: str = ""
    sample: int = 0
    only_tables: list[str] = field(default_factory=list)  # empty: every table in the scope
    custom_rules: int = 0
    disabled_rules: list[str] = field(default_factory=list)
    server: str = ""
    identity: dict[str, Any] = field(default_factory=dict)
    cancelled: bool = False
    problems: list[str] = field(default_factory=list)  # about the scope as a whole
    tables: list[TableCoverage] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Manifest:
        data = dict(data)
        data["tables"] = [
            TableCoverage(**{**t, "columns": [ColumnCoverage(**c) for c in t.get("columns", [])]})
            for t in data.get("tables", [])
        ]
        return cls(**data)

    def totals(self) -> dict[str, int]:
        found: dict[str, int] = {}
        for table in self.tables:
            found[table.status] = found.get(table.status, 0) + 1
        return found

    @property
    def readable(self) -> int:
        return sum(t.status in (SAMPLED, INSPECTED, EMPTY) for t in self.tables)


@dataclass
class Readiness:
    coverage: list[str] = field(default_factory=list)  # something was not looked at
    decisions: list[str] = field(default_factory=list)  # a person has to decide
    unresolved: list[str] = field(default_factory=list)  # does not stop masking, but stops release
    below_threshold: list[str] = field(default_factory=list)  # reported, not critical

    @property
    def ready(self) -> bool:
        return not self.coverage and not self.decisions


def assess(plan: MaskPlan) -> Readiness:
    """Work out from the evidence, never from a stored flag, whether a plan may be executed."""
    result = Readiness()
    if not plan.manifest:
        result.coverage.append("this plan has no scan manifest: revalidate it")
        return result
    manifest = Manifest.from_dict(plan.manifest)
    rules = {(t.schema, t.table, r.column) for t in plan.tables for r in t.rules}
    result.coverage += manifest.problems
    result.unresolved += [f"the detection rule '{r}' was switched off" for r in manifest.disabled_rules]
    if manifest.cancelled:
        result.coverage.append("the scan was cancelled")
    if not manifest.readable:
        result.coverage.append("no table could be read" if manifest.tables else "no table is visible to this account")
    for table in manifest.tables:
        name = f"{table.schema}.{table.table}"
        if plan.excluded(table.schema, table.table):
            continue
        if table.status in _OPEN:
            result.coverage.append(f"{name}: {table.status}{': ' + table.detail if table.detail else ''}")
            continue
        if table.status == METADATA:
            result.coverage.append(f"{name}: only names were examined")
            continue
        for column in table.columns:
            if plan.excluded(table.schema, table.table, column.name):
                continue
            label, planned = f"{name}.{column.name}", (table.schema, table.table, column.name) in rules
            if column.status in (FAILED, LEFT_OUT):
                result.coverage.append(f"{label}: {column.detail or column.status}")
            elif column.status == LIMITED:
                message = f"{label}: inspection is incomplete ({column.detail})"
                (result.unresolved if planned else result.coverage).append(message)
            elif column.status in (UNSUPPORTED, ALL_NULL) and not planned:
                result.unresolved.append(f"{label}: {column.status} ({column.data_type}), content was not examined")
    for c in manifest.candidates:
        key = (c["schema"], c["table"], c["column"])
        if key in rules or plan.excluded(*key):
            continue
        label = f"{'.'.join(key)}: {c['category']} ({c['confidence']} confidence, {c['sensitivity']} sensitivity)"
        if c["action"] == "block":
            result.decisions.append(f"{label} has no safe automatic method")
        elif c["action"] == "review":
            result.decisions.append(f"{label} needs a review")
        elif c["sensitivity"] == "critical":
            result.decisions.append(f"{label} is neither planned nor excluded")
        else:
            result.below_threshold.append(label)
    return result


def new_manifest(**values: Any) -> Manifest:
    from dbmasker import __version__

    return Manifest(created=dt.datetime.now().isoformat(timespec="seconds"), tool=__version__, **values)
