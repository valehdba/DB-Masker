"""Checks around a job: predicted unique collisions before it, evidence of masking after it."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass

from dbmasker.db.base import Adapter
from dbmasker.engine.state import _canonical
from dbmasker.masking import documents
from dbmasker.masking.methods import Masker
from dbmasker.models import ForeignKeyRef, Table

SAMPLE_SIZE = 1000
_CHUNK = 1000
#: Methods that replace every value, so an original showing up afterwards is a finding.
_STRICT = {"hash", "email", "format_preserving", "phone", "credit_card", "iban", "tckn", "redact", "document"}
#: Output that cannot be mistaken for another row's original.
_DISJOINT = {"hash", "email", "redact"}
#: Shorter values come from a space so small that a coincidental match means nothing.
_MIN_STRICT_LENGTH = 6


@dataclass
class Check:
    table: str
    column: str
    name: str
    status: str  # pass | fail | info
    detail: str


def digest(secret: bytes, value: object) -> str:
    return hmac.new(secret, _canonical(value).encode("utf-8", "replace"), hashlib.sha256).hexdigest()


def _fingerprint(secret: bytes, key: tuple, value: object) -> str:
    return digest(secret, "\x1f".join([*(_canonical(k) for k in key), _canonical(value)]))


Parts = Callable[[object], list[tuple[str, str]]]  # value -> (where in the value, text)


def whole(value: object) -> list[tuple[str, str]]:
    return [("", _canonical(value))]


def document_parts(masker: Masker) -> Parts:
    """The values inside a document that must be gone afterwards: fields with a strict method."""
    strict = {path for path, f in masker.fields.items() if f["rule"].method in _STRICT | {"nullify"}}

    def parts(value: object) -> list[tuple[str, str]]:
        try:
            found = documents.leaves(str(value))
        except documents.DocumentError:
            return []
        return [(leaf.path, leaf.value) for leaf in found if leaf.path in strict and leaf.value]

    return parts


def sample_digests(
    adapter: Adapter, table: Table, columns: list[str], key: list[str], secret: bytes,
    parts: dict[str, Parts] | None = None,
) -> dict:
    """Keyed fingerprints of some original values: they can be searched for, not read back.

    With a key that is not being masked, the key is part of the fingerprint, so
    the check is about the same row. Without one, only the column can be searched.
    """
    rows = adapter.sample_rows(table, [*key, *columns], SAMPLE_SIZE)
    width = len(key)
    found = {}
    for i, column in enumerate(columns, start=width):
        marks: dict[str, set] = {"long": set(), "short": set()}
        split = (parts or {}).get(column, whole)
        for row in rows:
            if row[i] not in (None, ""):
                for where, text in split(row[i]):
                    size = "long" if len(text) >= _MIN_STRICT_LENGTH else "short"
                    marks[size].add(_fingerprint(secret, (*row[:width], where), text))
        found[column] = {"key": key, "long": sorted(marks["long"]), "short": sorted(marks["short"])}
    return found


def predict_collisions(
    reader: Adapter, lookup: Adapter, table: Table, column: str, masker: Masker,
    stop: Callable[[], None],
) -> int:
    """How many new values of a unique column already belong to another row.

    Rows are updated in place, so such a value can violate the unique constraint half way.
    """
    found = 0
    for values in reader.stream_column(table, column, _CHUNK):
        stop()
        changed = []
        for old in values:
            if old not in (None, ""):
                new = masker(old)
                if new != old:
                    changed.append(new)
        found += len(lookup.values_present(table, column, changed))
        lookup.rollback()
        if found:
            break
    reader.rollback()
    return found


def verify_column(
    adapter: Adapter, table: Table, column: str, method: str, samples: dict, secret: bytes,
    stop: Callable[[], None], split: Parts = whole,
) -> Check:
    name = table.full_name
    if method == "nullify":
        left = adapter.count_not_null(table, column)
        adapter.rollback()
        return Check(name, column, "values removed", "fail" if left else "pass",
                     f"{left} non-null values remain" if left else "column is entirely NULL")
    long, short = set(samples.get("long", ())), set(samples.get("short", ()))
    total = len(long) + len(short)
    if not total:
        return Check(name, column, "original values", "info", "no original values were sampled")
    key = samples.get("key", [])
    hits_long, hits_short = set(), set()
    for rows in adapter.stream_columns(table, [*key, column], _CHUNK):
        stop()
        for *key_values, value in rows:
            if value not in (None, ""):
                for where, text in split(value):
                    mark = _fingerprint(secret, (*key_values, where), text)
                    if mark in long:
                        hits_long.add(mark)
                    elif mark in short:
                        hits_short.add(mark)
    adapter.rollback()
    hits = len(hits_long) + len(hits_short)
    what = "sampled rows" if key else "sampled originals"
    if not hits:
        ok = f"none of {total} {what} still hold the original" if key else f"none of {total} {what} remain"
        return Check(name, column, "original values", "pass", ok)
    detail = (f"{hits} of {total} sampled rows still hold the original value" if key
              else f"{hits} of {total} sampled originals are present in the column")
    # without a key, another row's new value may legitimately equal an old one
    coincidence = not key and method not in _DISJOINT and len(hits_long) <= max(2, total // 100)
    if method in _STRICT and hits_long and not coincidence:
        return Check(name, column, "original values", "fail", detail)
    return Check(name, column, "original values", "info",
                 f"{detail} (can be expected with '{method}': review)")


def verify_reference(adapter: Adapter, fk: ForeignKeyRef) -> Check:
    orphans = adapter.count_orphans(fk)
    adapter.rollback()
    return Check(f"{fk.schema}.{fk.table}", ", ".join(fk.columns), f"reference {fk.name}",
                 "fail" if orphans else "pass",
                 f"{orphans} rows have no parent in {fk.ref_schema}.{fk.ref_table}" if orphans
                 else f"every value exists in {fk.ref_schema}.{fk.ref_table}")
