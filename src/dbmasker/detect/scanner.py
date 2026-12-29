"""Discover sensitive columns from names and values, and account for everything that was not looked at."""

from __future__ import annotations

import logging
import re
import secrets
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal
from typing import Any

from dbmasker.db.base import CHECKPOINT_TABLE, Adapter
from dbmasker.db.checks import BLOCK, UNKNOWN
from dbmasker.detect import az_telecom, custom
from dbmasker.detect import coverage as cov
from dbmasker.detect import validators as v
from dbmasker.detect.coverage import ColumnCoverage, Manifest, TableCoverage, table_fingerprint
from dbmasker.detect.rules import BY_ID, CATEGORIES, Category, match_name
from dbmasker.errors import InputError, safe_error
from dbmasker.masking import documents
from dbmasker.masking.methods import CARD_IN_TEXT, DATE_LIKE, IBAN_IN_TEXT, PHONE_IN_TEXT
from dbmasker.models import Column, Finding, Table

log = logging.getLogger("dbmasker.scan")

SCANNABLE = ("string", "int", "decimal", "date", "datetime", "json", "xml")
MODES = ("quick", "spread")
TEXT = "@text"  # deep inspection of every text and document column
PROFILES = {"": "General", az_telecom.ID: "Azerbaijan telecom"}
MAX_VALUE_CHARS = 2000  # for judging whole values; text inside them is searched beyond it
#: Above this, looking for the few filled rows of an all-NULL column could read too much.
MAX_FILL_SEARCH = 5_000_000
_DEEP_BATCH = 500
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ][\d:.+\-Z]+)?$")
_INTL_PHONE = re.compile(r"(?<![\w.+])\+\d[\d ()\-]{7,16}\d(?![\w.])")


@dataclass(frozen=True)
class Limits:
    document_chars: int = 200_000
    paths: int = 500


QUICK, DEEP = Limits(), Limits(20_000_000, 20_000)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned_tables: int = 0  # read successfully, empty ones included
    cancelled: bool = False
    manifest: Manifest = field(default_factory=Manifest)


def plain_text(value: Any) -> str:
    """Numbers without exponent or rounding; text as it is, so leading zeros survive."""
    if isinstance(value, float):
        value = Decimal(repr(value))
    if isinstance(value, Decimal):
        text = format(value, "f")
        return text.rstrip("0").rstrip(".") if "." in text else text
    return str(value)


def _ratio(values: Sequence[str], check: Callable[[str], bool]) -> float:
    return sum(1 for x in values if check(x)) / len(values) if values else 0.0


def entities(text: str, profile: str) -> set[str]:
    """Kinds of personal data inside a longer text."""
    found = set()
    if "@" in text and v.EMAIL_RE.search(text):
        found.add("email")
    if any(v.is_iban(m.group()) for m in IBAN_IN_TEXT.finditer(text)):
        found.add("iban")
    if any(v.is_credit_card(m.group().strip()) for m in CARD_IN_TEXT.finditer(text)):
        found.add("credit_card")
    if profile == az_telecom.ID:
        if any(v.az_number(m.group()) and not DATE_LIKE.match(m.group()) for m in PHONE_IN_TEXT.finditer(text)):
            found.add("phone")
    elif _INTL_PHONE.search(text):
        found.add("phone")
    return found


def _analyze_field(path: str, values: list[tuple[str, str]], profile: str) -> tuple[dict | None, str]:
    """One path inside the documents, judged like a column: ``(field rule, what needs a review)``."""
    name, parent = documents.leaf_name(path)
    texts = [text for text, _ in values]
    numeric = all(kind == "number" for _, kind in values)
    if numeric:
        kind = "int" if all(t.lstrip("-").isdigit() for t in texts) else "decimal"
    else:
        kind = "date" if all(_DATE.match(t) for t in texts) else "string"
    found = analyze_column(Table("", parent), Column(name, kind, kind), texts, profile)
    if found is None or found.method == "text_scrub":
        return None, ""  # unlisted text is scrubbed anyway
    if found.action != "mask":
        return None, f"{path} ({found.category})"
    params = found.params or dict(BY_ID[found.category].params)
    return {"path": path, "method": found.method, "category": found.category, "params": params}, ""


def analyze_document(
    table: Table, column: Column, values: Sequence[Any], profile: str = "", limits: Limits = QUICK,
    notes: list[str] | None = None, any_hit: bool = False,
) -> tuple[bool, Finding | None]:
    """``(column holds documents, finding)``. Reached limits are added to ``notes``."""
    notes = notes if notes is not None else []
    texts = [str(x) for x in values if x not in (None, "")]
    longer = [t for t in texts if len(t) > limits.document_chars]
    if longer and (column.kind != "string" or any(t.lstrip()[:1] in "{[<" for t in longer)):
        notes.append(f"{len(longer)} document(s) over {limits.document_chars:,} characters")
    texts = [t for t in texts if len(t) <= limits.document_chars]
    formats = [documents.detect_format(t) for t in texts]
    parsed = [(t, f) for t, f in zip(texts, formats, strict=True) if f]
    if not parsed or (column.kind == "string" and len(parsed) < 0.8 * len(texts)):
        if column.kind in ("json", "xml") and len(parsed) < len(texts):
            notes.append(f"{len(texts) - len(parsed)} document(s) could not be parsed")
        return False, None
    if len(parsed) < len(texts):
        notes.append(f"{len(texts) - len(parsed)} document(s) could not be parsed")
    paths: dict[str, list[tuple[str, str]]] = {}
    ignored: set[str] = set()
    hidden: dict[str, int] = {}  # personal data in text that no field name points at
    for text, fmt in parsed:
        for leaf in documents.leaves(text, fmt):
            if leaf.kind != "comment" and leaf.value:
                if leaf.path in paths or len(paths) < limits.paths:
                    paths.setdefault(leaf.path, []).append((leaf.value, leaf.kind))
                else:
                    ignored.add(leaf.path)
            if profile or any_hit:
                for kind in entities(leaf.value, profile):
                    hidden[kind] = hidden.get(kind, 0) + 1
            elif v.EMAIL_RE.search(leaf.value):
                hidden["email"] = hidden.get("email", 0) + 1
    if ignored:
        notes.append(f"more than {limits.paths:,} different paths, at least {len(ignored):,} not examined")
    judged = [_analyze_field(p, x, profile) for p, x in sorted(paths.items())]
    fields, reviews = [f for f, _ in judged if f], [r for _, r in judged if r]
    if not fields and not hidden and not reviews:
        return True, None
    category = BY_ID["document"]
    score = 0.85 if fields else 0.6
    shown = ", ".join(f"{f['path']} ({f['category']})" for f in fields[:12])
    more = f" and {len(fields) - 12} more" if len(fields) > 12 else ""
    parts = []
    if fields:
        parts.append(f"{parsed[0][1].upper()} fields: {shown}{more}")
    elif hidden:
        parts.append(f"{', '.join(sorted(hidden))} inside documents")
    if reviews:
        parts.append(f"needs review: {', '.join(reviews[:12])}")
    params: dict[str, Any] = {"fields": fields}
    if profile:
        params["canonical"] = True
    return True, Finding(
        schema=table.schema, table=table.name, column=column.name, data_type=column.data_type,
        category=category.id, confidence="High" if fields else "Medium", score=score, evidence="; ".join(parts),
        method=category.method, advice=category.advice, row_estimate=table.row_estimate, params=params,
        sensitivity=category.sensitivity, action="review" if reviews else "mask",
        reasons=[*(["document:fields"] if fields else []), *(f"document:{k}" for k in sorted(hidden)),
                 *(["document:review"] if reviews else [])],
        matches=sum(hidden.values()) or len(fields), examined=len(parsed),
    )


def analyze_column(
    table: Table, column: Column, values: Sequence[Any], profile: str = "", any_hit: bool = False,
    rule_set: custom.RuleSet | None = None,
) -> Finding | None:
    whole = [plain_text(x).strip() for x in values if x is not None]
    whole = [t for t in whole if t]
    texts = [t[:MAX_VALUE_CHARS] for t in whole]
    if rule_set is not None:
        found = custom.match(rule_set, table, column, texts)
        if found:
            return found
    if profile == az_telecom.ID:
        decided, found = az_telecom.analyze(table, column, texts)
        if decided:
            return found
    named = match_name(column.name, table.name)
    if named and column.kind not in named[0].kinds:
        named = None

    category: Category | None = None
    score, evidence, reasons, matches = 0.0, [], [], 0
    if named:
        category, score = named
        evidence.append("column name")
        reasons.append(f"name:{category.id}")

    if texts and column.kind == "string":
        if category and category.validator:
            ratio = _ratio(texts, category.validator)
            if ratio >= 0.5:
                score = min(1.0, score + 0.3 * ratio)
                evidence.append(f"{ratio:.0%} of sampled values match")
                reasons.append(f"value:{category.id}")
                matches = round(ratio * len(texts))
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
                reasons, matches = [f"value:{category.id}"], round(best[0] * len(texts))
            else:
                if profile or any_hit:
                    kinds = [k for k in (entities(t, profile) for t in whole) if k]
                    hits, names = len(kinds), sorted(set().union(*kinds)) if kinds else []
                else:
                    hits = sum(bool(v.EMAIL_RE.search(t)) and not v.is_email(t) for t in whole)
                    names = ["email"]
                embedded = hits / len(whole)
                if embedded >= 0.05 or (any_hit and hits):
                    category = BY_ID["free_text"]
                    score = max(score, 0.6 if any_hit else 0.0, 0.5 + 0.4 * embedded)
                    what = "email addresses" if names == ["email"] else ", ".join(names)
                    evidence.append(f"{what} inside {embedded:.0%} of values" if embedded >= 0.005
                                    else f"{what} inside {hits} of {len(whole)} values")
                    reasons += [f"embedded:{n}" for n in names]
                    matches = hits

    if category is None or score < 0.45:
        return None
    confidence = "High" if score >= 0.8 else ("Medium" if score >= 0.6 else "Low")
    params = {"canonical": True} if profile and category.id == "free_text" else {}
    return Finding(
        schema=table.schema, table=table.name, column=column.name, data_type=column.data_type,
        category=category.id, confidence=confidence, score=round(score, 2), evidence="; ".join(evidence),
        method=category.method, advice=category.advice, row_estimate=table.row_estimate, params=params,
        sensitivity=category.sensitivity, reasons=reasons, matches=matches, examined=len(texts),
    )


def _judge(table: Table, column: Column, values: Sequence[Any], profile: str, limits: Limits,
           notes: list[str], any_hit: bool = False, rule_set: custom.RuleSet | None = None) -> Finding | None:
    is_document, finding = False, None
    if column.kind in ("string", "json", "xml"):
        is_document, finding = analyze_document(table, column, values, profile, limits, notes, any_hit)
    if not is_document and column.kind not in ("json", "xml"):
        finding = analyze_column(table, column, values, profile, any_hit, rule_set)
    return finding


def _merge(old: Finding | None, new: Finding | None) -> Finding | None:
    """Findings from two parts of one column."""
    if old is None or new is None:
        return new or old
    best, other = (old, new) if old.score >= new.score else (new, old)
    total = {"matches": old.matches + new.matches, "examined": old.examined + new.examined}
    if best.category == other.category == "document":
        fields = {f["path"]: f for f in [*other.params["fields"], *best.params["fields"]]}
        return replace(best, params={**best.params, "fields": sorted(fields.values(), key=lambda f: f["path"])},
                       action="review" if "review" in (old.action, new.action) else "mask",
                       reasons=sorted({*old.reasons, *new.reasons}), **total)
    if best.category == other.category:
        return replace(best, action="review" if "review" in (old.action, new.action) else best.action,
                       reasons=sorted({*old.reasons, *new.reasons}), **total)
    return replace(best, examined=total["examined"])


class _Scan:
    def __init__(self, adapter: Adapter, result: ScanResult, sample: int, mode: str, profile: str,
                 deep: set[str], excluded: dict[tuple[str, str, str], str],
                 cancel: threading.Event | None, kinds: set[str], rule_set: custom.RuleSet) -> None:
        self.kinds, self.rule_set = kinds, rule_set
        self.adapter, self.result, self.sample, self.mode = adapter, result, sample, mode
        self.profile, self.deep, self.excluded = profile, deep, excluded
        self.cancel = cancel or threading.Event()

    def is_deep(self, table: Table, column: Column) -> bool:
        wanted = {"*", table.full_name, f"{table.full_name}.{column.name}"}
        if column.kind in ("string", "json", "xml"):
            wanted.add(TEXT)
        return bool(wanted & self.deep)

    def scannable(self, column: Column) -> bool:
        if self.kinds and column.kind not in self.kinds:
            return False
        return not column.generated and (column.kind in SCANNABLE or bool(self.profile) and column.kind == "float")

    def _read(self, table: Table, columns: list[Column]) -> tuple[list[tuple], str]:
        names = [c.name for c in columns]
        regions = getattr(self.adapter, "sample_regions", None)
        if self.mode == "quick" or regions is None:
            return self.adapter.sample_rows(table, names, self.sample), "first rows"
        return regions(table, names, self.sample)

    def _recover(self, exc: Exception) -> None:
        self.adapter.rollback()
        if self.adapter.is_transient(exc):
            self.adapter.close()
            self.adapter.connect()

    def table(self, table: Table) -> TableCoverage:
        entry = TableCoverage(table.schema, table.name, cov.SAMPLED, row_estimate=table.row_estimate,
                              fingerprint=table_fingerprint(table))
        reason = self.excluded.get((table.schema, table.name, ""))
        if reason:
            entry.status, entry.detail = cov.EXCLUDED, reason
            return entry
        hidden = [c for c in getattr(self.adapter, "visibility", lambda _: [])(table) if c.status in (BLOCK, UNKNOWN)]
        columns = [c for c in table.columns if self.scannable(c)
                   and not self.excluded.get((table.schema, table.name, c.name))]
        values: dict[str, list[Any]] = {c.name: [] for c in columns}
        failed: dict[str, str] = {}
        rows: list[tuple] = []
        if self.sample > 0:
            rows, failed = self._sample(table, columns, entry)
            for position, column in enumerate(columns):
                if column.name not in failed:
                    values[column.name] = [r[position] for r in rows]
            if entry.status == cov.SAMPLED and self.mode != "quick":
                self._fill(table, columns, values, failed, entry)
        else:
            entry.status, entry.detail = cov.METADATA, "names only, as requested"
        deep = self._deep(table, [c for c in columns if self.is_deep(table, c)], entry) if (
            entry.status == cov.SAMPLED) else {}
        for column in table.columns:
            entry.columns.append(self._column(table, column, entry, values, failed, deep))
        if hidden:  # whatever was read may be a subset, or not the real values
            entry.status, entry.detail = "rows hidden", "; ".join(c.reason for c in hidden)
        if entry.status in (cov.FAILED, "rows hidden"):
            self.result.errors.append(f"{table.full_name}: {entry.detail}")
        else:
            self.result.scanned_tables += entry.status != cov.METADATA
        return entry

    def _sample(self, table: Table, columns: list[Column], entry: TableCoverage) -> tuple[list[tuple], dict[str, str]]:
        wanted = columns or table.columns[:1]  # prove that the table can be read, whatever it holds
        for attempt in (1, 2):
            try:
                rows, entry.method = self._read(table, wanted)
                break
            except Exception as exc:  # one unreadable table must not stop the scan
                log.warning("sampling %s failed: %s", table.full_name, safe_error(exc))
                again = attempt == 1 and self.adapter.is_transient(exc)
                self._recover(exc)
                if again:
                    continue
                return self._sample_single(table, columns, entry, safe_error(exc))
        entry.rows_examined = len(rows)
        if not rows:
            entry.status = cov.EMPTY
        return (rows if columns else []), {}

    def _sample_single(self, table: Table, columns: list[Column], entry: TableCoverage,
                       reason: str) -> tuple[list[tuple], dict[str, str]]:
        """After a failure: is it the table, or only some of its columns?"""
        lists: list[list[Any]] = []
        failed: dict[str, str] = {}
        for column in columns:
            try:
                lists.append([r[0] for r in self.adapter.sample_rows(table, [column.name], self.sample)])
            except Exception as exc:
                failed[column.name] = safe_error(exc)
                self._recover(exc)
                lists.append([])
        if len(failed) == len(columns):
            entry.status, entry.detail = cov.FAILED, reason
            return [], failed
        size = max(map(len, lists))
        entry.rows_examined, entry.method = size, "first rows, column by column"
        return list(zip(*[x + [None] * (size - len(x)) for x in lists], strict=True)), failed

    def _fill(self, table: Table, columns: list[Column], values: dict, failed: dict, entry: TableCoverage) -> None:
        """Columns that were NULL in every sampled row: look for rows where they are filled."""
        blank = [c for c in columns if c.nullable and c.name not in failed and not any(
            x is not None for x in values[c.name])]
        search = getattr(self.adapter, "sample_filled", None)
        if not blank or search is None or table.row_estimate > MAX_FILL_SEARCH:
            return
        try:
            rows = search(table, [c.name for c in blank], self.sample)
        except Exception as exc:
            log.warning("search for filled rows in %s failed: %s", table.full_name, safe_error(exc))
            self._recover(exc)
            for column in blank:
                failed[column.name] = f"NULL in all sampled rows, search for others failed: {safe_error(exc)}"
            return
        for position, column in enumerate(blank):
            values[column.name] = [r[position] for r in rows]
        entry.method += ", plus filled rows of sparse columns" if rows else ""

    def _deep(self, table: Table, columns: list[Column], entry: TableCoverage) -> dict[str, dict]:
        """Read every row of the chosen columns in bounded memory."""
        found: dict[str, dict] = {c.name: {"finding": None, "notes": [], "values": 0, "longest": 0, "error": ""}
                                  for c in columns}
        if not columns:
            return found
        rows_read = 0
        try:
            for rows in self.adapter.stream_columns(table, [c.name for c in columns], _DEEP_BATCH):
                if self.cancel.is_set():
                    raise InputError("the deep inspection was cancelled")
                rows_read += len(rows)
                for position, column in enumerate(columns):
                    filled = [r[position] for r in rows if r[position] is not None]
                    if filled:
                        state = found[column.name]
                        state["values"] += len(filled)
                        state["longest"] = max(state["longest"], *(len(str(x)) for x in filled))
                        state["finding"] = _merge(state["finding"], _judge(
                            table, column, filled, self.profile, DEEP, state["notes"], any_hit=True, rule_set=self.rule_set))
        except Exception as exc:
            log.warning("deep inspection of %s failed: %s", table.full_name, safe_error(exc))
            self._recover(exc)
            for state in found.values():
                state["error"] = safe_error(exc)
        self.adapter.rollback()
        entry.rows_examined = max(entry.rows_examined, rows_read)
        entry.method += f"; {len(columns)} column(s) read completely"
        return found

    def _column(self, table: Table, column: Column, entry: TableCoverage, values: dict, failed: dict,
                deep: dict) -> ColumnCoverage:
        def state(status: str, detail: str = "", count: int = 0, longest: int = 0) -> ColumnCoverage:
            return ColumnCoverage(column.name, column.data_type, status, count, detail, longest)

        reason = self.excluded.get((table.schema, table.name, column.name))
        if reason:
            return state(cov.EXCLUDED, reason)
        if column.generated:
            return state(cov.GENERATED, "filled by the server")
        if self.kinds and column.kind in SCANNABLE and column.kind not in self.kinds:
            return state(cov.LEFT_OUT, "this column type was left out of the scan")
        if not self.scannable(column):
            if column.kind in ("bool", "uuid", "float"):
                return state(cov.IRRELEVANT)
            return state(cov.EMPTY if entry.status == cov.EMPTY else cov.UNSUPPORTED)
        found = [x for x in values[column.name] if x is not None]
        notes: list[str] = []
        finding = _judge(table, column, found, self.profile, QUICK, notes, rule_set=self.rule_set)
        inspected = deep.get(column.name)
        if inspected is not None:
            finding, notes = _merge(finding, inspected["finding"]), list(inspected["notes"])
        if finding is not None and finding.category in self.rule_set.disabled:
            notes.append(f"matches the disabled rule '{finding.category}'")
            finding = None
        if finding is not None:
            self.result.findings.append(finding)
        if entry.status == cov.METADATA:
            return state(cov.METADATA)
        if entry.status == cov.FAILED or column.name in failed:
            return state(cov.FAILED, failed.get(column.name, entry.detail))
        if entry.status == cov.EMPTY:
            return state(cov.EMPTY)
        measured = [len(x) for x in found if isinstance(x, str)]
        if inspected is not None:
            if inspected["error"]:
                return state(cov.LIMITED, inspected["error"], inspected["values"], inspected["longest"])
            status = cov.LIMITED if notes else cov.INSPECTED if inspected["values"] else cov.ALL_NULL
            return state(status, "; ".join(sorted(set(notes))), inspected["values"], inspected["longest"])
        longest = max(measured, default=0)
        if notes:
            return state(cov.LIMITED, "; ".join(notes), len(found), longest)
        return state(cov.SAMPLED if found else cov.ALL_NULL, "", len(found), longest)


def scan(
    adapter: Adapter,
    schemas: Sequence[str] | None = None,
    sample_size: int = 200,
    progress: Callable[[int, int, str], None] | None = None,
    cancel: threading.Event | None = None,
    *,
    profile: str = "",
    mode: str = "spread",
    deep: Iterable[str] = (),
    inventory: Iterable[str] = (),
    exclusions: Iterable[dict[str, str]] = (),
    tables: Iterable[str] = (),
    kinds: Iterable[str] = (),
    rule_set: custom.RuleSet | None = None,
) -> ScanResult:
    """``tables`` narrows the scope to some tables, ``kinds`` to some column types."""
    if profile not in PROFILES:
        raise InputError(f"unknown discovery profile '{profile}'")
    if mode not in MODES:
        raise InputError(f"unknown sampling mode '{mode}'")
    exclusions = list(exclusions)
    for entry in exclusions:
        if not str(entry.get("reason", "")).strip():
            raise InputError(f"the exclusion of {entry.get('schema')}.{entry.get('table')} needs a reason")
    rule_set = rule_set if rule_set is not None else custom.load()
    result = ScanResult(tables=adapter.list_tables(schemas))
    chosen = sorted(set(tables))
    if chosen:
        inventory = [*inventory, *chosen]
        wanted = {name.casefold() for name in chosen}
        result.tables = [t for t in result.tables if t.full_name.casefold() in wanted]
    inventory = sorted(set(inventory))
    manifest = result.manifest = cov.new_manifest(
        scan_id=secrets.token_hex(8), schemas=sorted(schemas or []), inventory=inventory, profile=profile,
        mode=mode if sample_size > 0 else cov.METADATA, sample=sample_size, only_tables=chosen,
        custom_rules=sum(r.enabled for r in rule_set.rules), disabled_rules=sorted(rule_set.disabled))
    identify = getattr(adapter, "identity", None)
    if identify is not None:
        try:
            who = identify()
            manifest.server = who.version
            manifest.identity = {"engine": who.engine, "fields": who.fields, "node": who.node}
            if who.unknown:
                manifest.problems.append(f"the server identity is incomplete: {', '.join(who.unknown)} not readable")
        except Exception as exc:
            manifest.problems.append(f"the server identity could not be read: {safe_error(exc)}")
            adapter.rollback()
    seen = {t.schema.casefold() for t in result.tables}
    denied = []
    try:
        denied = [(s, n) for s, n in getattr(adapter, "denied_tables", lambda _: [])(schemas)
                  if n.lower() != CHECKPOINT_TABLE]
    except Exception as exc:
        manifest.problems.append(f"tables without SELECT privilege could not be listed: {safe_error(exc)}")
        adapter.rollback()
    if chosen:
        denied = [(s, n) for s, n in denied if f"{s}.{n}".casefold() in wanted]
    for schema, name in denied:
        manifest.tables.append(TableCoverage(schema, name, "denied", detail="no SELECT privilege"))
        result.errors.append(f"{schema}.{name}: no SELECT privilege")
        seen.add(schema.casefold())
    for schema in schemas or []:
        if schema.casefold() not in seen:
            manifest.problems.append(f"schema {schema}: no table is visible, it is empty, missing or not accessible")
    known = {f"{t.schema}.{t.name}".casefold() for t in [*result.tables]} | {
        f"{s}.{n}".casefold() for s, n in denied}
    for name in inventory:
        if name.casefold() not in known:
            schema, _, table_name = name.partition(".")
            manifest.tables.append(TableCoverage(
                schema, table_name, "missing", detail="in the inventory but not visible: unknown whether it exists"))

    excluded = {(e.get("schema", ""), e.get("table", ""), e.get("column", "")): e["reason"] for e in exclusions}
    work = _Scan(adapter, result, sample_size, mode, profile, set(deep), excluded, cancel,
                 set(kinds), rule_set)
    total = len(result.tables)
    for index, table in enumerate(result.tables):
        if cancel is not None and cancel.is_set():
            result.cancelled = manifest.cancelled = True
            manifest.tables += [TableCoverage(t.schema, t.name, cov.CANCELLED, row_estimate=t.row_estimate,
                                              fingerprint=table_fingerprint(t)) for t in result.tables[index:]]
            break
        if progress:
            progress(index, total, table.full_name)
        manifest.tables.append(work.table(table))
    if cancel is not None and cancel.is_set():
        result.cancelled = manifest.cancelled = True
    if progress:
        progress(total, total, "")
    _finish(result)
    return result


def merge(old: ScanResult, new: ScanResult) -> ScanResult:
    """Put a repeated scan of some tables in the place of their earlier results."""
    again = {(t.schema, t.table) for t in new.manifest.tables}
    merged = ScanResult(
        findings=[f for f in old.findings if (f.schema, f.table) not in again] + new.findings,
        tables=[t for t in old.tables if (t.schema, t.name) not in again] + new.tables, cancelled=new.cancelled)
    manifest = merged.manifest = replace(old.manifest, tables=[
        *(t for t in old.manifest.tables if (t.schema, t.table) not in again), *new.manifest.tables])
    manifest.tables.sort(key=lambda t: (t.schema, t.table))
    manifest.cancelled = any(t.status == cov.CANCELLED for t in manifest.tables)
    if manifest.identity != new.manifest.identity:
        raise InputError("the repeated scan was answered by another database")
    merged.errors = [f"{t.schema}.{t.table}: {t.detail or t.status}" for t in manifest.tables
                     if t.status in (cov.FAILED, "rows hidden", "denied")]
    merged.scanned_tables = manifest.readable
    _finish(merged)
    return merged


def _finish(result: ScanResult) -> None:
    result.findings.sort(key=lambda f: (-f.score, f.schema, f.table, f.column))
    result.manifest.candidates = [
        {k: getattr(f, k) for k in ("schema", "table", "column", "category", "confidence", "sensitivity", "action",
                                    "reasons", "matches", "examined")} for f in result.findings]
