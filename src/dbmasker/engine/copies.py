"""Places that keep real values after a table is masked. Read only: they are reported, never changed."""

from __future__ import annotations

import re

from dbmasker.db.base import Adapter
from dbmasker.errors import safe_error
from dbmasker.models import MaskPlan, Table

_COPY_WORDS = {"bak", "backup", "bkp", "old", "copy", "hist", "history", "audit", "log", "archive",
               "arch", "tmp", "temp", "stg", "staging", "snapshot", "orig"}


def _words(name: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", name.lower()) if w]


def _looks_like_copy(name: str, source: str) -> bool:
    """``customers_bak_2024``, ``audit_customers`` or ``CUSTOMERS_HIST`` next to ``customers``."""
    words = _words(name)
    base = "_".join(_words(source))
    rest = "_".join(words).replace(base, "", 1) if base in "_".join(words) else None
    if rest is None:
        return False
    extra = _words(rest)
    return bool(extra) and all(w in _COPY_WORDS or w.isdigit() for w in extra)


def lookalike_tables(tables: list[Table], plan: MaskPlan) -> list[tuple[str, str]]:
    """Tables outside the plan that are named like a copy and share masked column names."""
    planned = {(t.schema, t.table) for t in plan.tables}
    found = []
    for item in plan.tables:
        masked = {r.column.lower() for r in item.rules}
        for other in tables:
            if (other.schema, other.name) in planned or not _looks_like_copy(other.name, item.table):
                continue
            shared = sorted(c.name for c in other.columns if c.name.lower() in masked)
            if shared:
                found.append((item.full_name, f"{other.full_name} looks like a copy and has "
                                              f"{', '.join(shared)}: add it to the plan or remove it"))
    return found


def find_copies(adapter: Adapter, plan: MaskPlan) -> list[tuple[str, str]]:
    """``(table of the plan, warning)``. A check this account may not run is reported as unknown."""
    found: list[tuple[str, str]] = []
    try:
        found += lookalike_tables(adapter.list_tables(None), plan)
    except Exception as exc:
        found.append(("-", f"UNKNOWN whether other tables hold copies: {safe_error(exc)}"))
    adapter.rollback()
    for item in plan.tables:
        columns = [r.column for r in item.rules]
        for check in adapter.copy_checks():
            try:
                found += [(item.full_name, m) for m in check(item.schema, item.table, columns)]
            except Exception as exc:
                found.append((item.full_name, f"UNKNOWN: {check.__name__.strip('_').replace('_', ' ')} could not be "
                                              f"checked for copies: {safe_error(exc)}"))
            adapter.rollback()
    return found
