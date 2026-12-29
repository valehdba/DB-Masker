"""Discover sensitive columns from names and sampled values."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from dbmasker.db.base import Adapter
from dbmasker.detect import validators as v
from dbmasker.detect.rules import BY_ID, CATEGORIES, Category, match_name
from dbmasker.masking import documents
from dbmasker.models import Column, Finding, Table

log = logging.getLogger("dbmasker.scan")

SCANNABLE = ("string", "int", "decimal", "date", "datetime", "json", "xml")
MAX_VALUE_CHARS = 2000
MAX_DOCUMENT_CHARS = 200_000
MAX_PATHS = 500
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ][\d:.+\-Z]+)?$")


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned_tables: int = 0
    cancelled: bool = False


def _ratio(values: Sequence[str], check: Callable[[str], bool]) -> float:
    return sum(1 for x in values if check(x)) / len(values) if values else 0.0


def _analyze_field(path: str, values: list[tuple[str, str]]) -> dict | None:
    """One path inside the documents, judged by its name and values like a column."""
    name, parent = documents.leaf_name(path)
    texts = [text for text, _ in values]
    numeric = all(kind == "number" for _, kind in values)
    if numeric:
        kind = "int" if all(t.lstrip("-").isdigit() for t in texts) else "decimal"
    else:
        kind = "date" if all(_DATE.match(t) for t in texts) else "string"
    found = analyze_column(Table("", parent), Column(name, kind, kind), texts)
    if found is None:
        return None
    method = found.method
    if method == "text_scrub":
        return None  # unlisted text is scrubbed anyway
    return {"path": path, "method": method, "category": found.category,
            "params": dict(BY_ID[found.category].params)}


def analyze_document(table: Table, column: Column, values: Sequence[Any]) -> tuple[bool, Finding | None]:
    """``(column holds documents, finding)``."""
    texts = [str(x) for x in values if x not in (None, "")]
    texts = [t for t in texts if len(t) <= MAX_DOCUMENT_CHARS]
    formats = [documents.detect_format(t) for t in texts]
    parsed = [(t, f) for t, f in zip(texts, formats, strict=True) if f]
    if not parsed or (column.kind == "string" and len(parsed) < 0.8 * len(texts)):
        return False, None
    paths: dict[str, list[tuple[str, str]]] = {}
    hidden = 0  # documents with personal data in text that no field name points at
    for text, fmt in parsed:
        for leaf in documents.leaves(text, fmt):
            if leaf.kind != "comment" and leaf.value and (leaf.path in paths or len(paths) < MAX_PATHS):
                paths.setdefault(leaf.path, []).append((leaf.value, leaf.kind))
            if v.EMAIL_RE.search(leaf.value):
                hidden += 1
    fields = [f for f in (_analyze_field(p, x) for p, x in sorted(paths.items())) if f]
    if not fields and not hidden:
        return True, None
    category = BY_ID["document"]
    score = 0.85 if fields else 0.6
    shown = ", ".join(f"{f['path']} ({f['category']})" for f in fields[:12])
    more = f" and {len(fields) - 12} more" if len(fields) > 12 else ""
    evidence = f"{parsed[0][1].upper()} fields: {shown}{more}" if fields else "email addresses inside documents"
    return True, Finding(
        schema=table.schema, table=table.name, column=column.name, data_type=column.data_type,
        category=category.id, confidence="High" if fields else "Medium", score=score, evidence=evidence,
        method=category.method, advice=category.advice, row_estimate=table.row_estimate,
        params={"fields": fields},
    )


def analyze_column(table: Table, column: Column, values: Sequence[Any]) -> Finding | None:
    texts = [str(x).strip()[:MAX_VALUE_CHARS] for x in values if x is not None]
    texts = [t for t in texts if t]
    named = match_name(column.name, table.name)
    if named and column.kind not in named[0].kinds:
        named = None

    category: Category | None = None
    score, evidence = 0.0, []
    if named:
        category, score = named
        evidence.append("column name")

    if texts and column.kind == "string":
        if category and category.validator:
            ratio = _ratio(texts, category.validator)
            if ratio >= 0.5:
                score = min(1.0, score + 0.3 * ratio)
                evidence.append(f"{ratio:.0%} of sampled values match")
        if not category or category.id == "free_text":
            best: tuple[float, Category] | None = None
            for candidate in CATEGORIES:
                if candidate.validator and candidate.strong_value and column.kind in candidate.kinds:
                    ratio = _ratio(texts, candidate.validator)
                    if ratio >= 0.6 and (best is None or ratio > best[0]):
                        best = (ratio, candidate)
            if best is None and len(texts) >= 5 and _ratio(texts, v.is_phone) >= 0.8:
                best = (_ratio(texts, v.is_phone) * 0.8, BY_ID["phone"])
            if best:
                category, score = best[1], 0.45 + 0.45 * best[0]
                evidence = [f"{best[0]:.0%} of sampled values match"]
            else:
                embedded = _ratio(texts, lambda t: bool(v.EMAIL_RE.search(t)) and not v.is_email(t))
                if embedded >= 0.05:
                    category = BY_ID["free_text"]
                    score = max(score, 0.5 + 0.4 * embedded)
                    evidence.append(f"email addresses inside {embedded:.0%} of values")

    if category is None or score < 0.45:
        return None
    confidence = "High" if score >= 0.8 else ("Medium" if score >= 0.6 else "Low")
    return Finding(
        schema=table.schema, table=table.name, column=column.name, data_type=column.data_type,
        category=category.id, confidence=confidence, score=round(score, 2), evidence="; ".join(evidence),
        method=category.method, advice=category.advice, row_estimate=table.row_estimate,
    )


def scan(
    adapter: Adapter,
    schemas: Sequence[str] | None = None,
    sample_size: int = 200,
    progress: Callable[[int, int, str], None] | None = None,
    cancel: threading.Event | None = None,
) -> ScanResult:
    result = ScanResult(tables=adapter.list_tables(schemas))
    total = len(result.tables)
    for index, table in enumerate(result.tables):
        if cancel is not None and cancel.is_set():
            result.cancelled = True
            break
        if progress:
            progress(index, total, table.full_name)
        columns = [c for c in table.columns if c.kind in SCANNABLE and not c.generated]
        if not columns:
            result.scanned_tables += 1
            continue
        try:
            rows = adapter.sample_rows(table, [c.name for c in columns], sample_size)
        except Exception as exc:  # one unreadable table must not stop the scan
            log.warning("sampling %s failed: %s", table.full_name, exc)
            result.errors.append(f"{table.full_name}: {exc}")
            adapter.rollback()
            if adapter.is_transient(exc):
                adapter.close()
                adapter.connect()
            rows = []
        for position, column in enumerate(columns):
            values = [r[position] for r in rows]
            is_document, finding = False, None
            if column.kind in ("string", "json", "xml"):
                is_document, finding = analyze_document(table, column, values)
            if not is_document and column.kind not in ("json", "xml"):
                finding = analyze_column(table, column, values)
            if finding:
                result.findings.append(finding)
        result.scanned_tables += 1
    if progress:
        progress(total, total, "")
    result.findings.sort(key=lambda f: (-f.score, f.schema, f.table, f.column))
    return result
