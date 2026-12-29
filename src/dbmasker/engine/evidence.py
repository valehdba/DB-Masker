"""One look at every row before the first write.

It finds values that cannot be masked, keys that would collide, and it records what
every row has to look like afterwards. The record holds keyed sums only: they can be
compared, but no value can be read back or guessed from them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import unicodedata
from collections.abc import Sequence
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from dbmasker.appdirs import write_json_atomic
from dbmasker.engine.state import _canonical
from dbmasker.masking import documents
from dbmasker.models import Column, UniqueKey

BUCKETS = 1024
_MODULUS = 2**128


def _stable(value: Any, document: bool) -> str | None:
    """The same text for a value before it is written and after it is read back."""
    if value is None or value == "":  # Oracle stores empty text as NULL
        return None
    if document:
        parts = []
        try:
            for leaf in documents.leaves(str(value)):
                text = leaf.value
                if leaf.kind == "number":
                    try:
                        text = _canonical(Decimal(text))
                    except InvalidOperation:
                        pass
                parts.append(f"{leaf.path}\x1e{text}")
            return "\x1f".join(sorted(parts))  # servers may reorder members and change spacing
        except documents.DocumentError:
            pass
    text = _canonical(value)
    return text[:-9] if text.endswith(" 00:00:00") else text  # a date may come back with a time


class ColumnSums:
    """Order-independent keyed sum per bucket of rows. Equal sums mean equal values in the same rows."""

    def __init__(self, secret: bytes, table: str, columns: Sequence[str], is_document: Sequence[bool]) -> None:
        self._base = hmac.new(secret, b"evidence\x00" + table.encode() + b"\x00", hashlib.sha256)
        self.columns, self.is_document = list(columns), list(is_document)
        self.sums = [[0] * BUCKETS for _ in columns]
        self.nulls = [0] * len(self.columns)
        self.rows = 0

    def _digest(self, *parts: str) -> int:
        h = self._base.copy()
        h.update("\x1d".join(parts).encode("utf-8", "surrogatepass"))
        return int.from_bytes(h.digest()[:16], "big")

    def add(self, key: Sequence[Any], values: Sequence[Any]) -> None:
        self.rows += 1
        identity = "\x1f".join(_canonical(k) for k in key)
        row_bucket = self._digest("row", identity) % BUCKETS if key else None
        for index, value in enumerate(values):
            text = _stable(value, self.is_document[index])
            if text is None:
                self.nulls[index] += 1
                text = "\x00null"
            mark = self._digest(self.columns[index], identity, text)
            bucket = mark % BUCKETS if row_bucket is None else row_bucket
            self.sums[index][bucket] = (self.sums[index][bucket] + mark) % _MODULUS

    def to_dict(self, key: Sequence[str]) -> dict:
        return {"key": list(key), "rows": self.rows, "columns": {
            name: {"nulls": self.nulls[i], "sums": [format(x, "x") for x in self.sums[i]]}
            for i, name in enumerate(self.columns)}}


class EvidenceFile:
    """Expected results of a job. Written completely before the first change, never rebuilt."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def save(self, tables: dict[str, dict], secret: bytes) -> None:
        body = json.dumps(tables, sort_keys=True)
        write_json_atomic(self.path, {"tables": tables, "mac": self._mac(body, secret)})

    def load(self, secret: bytes) -> dict[str, dict] | None:
        """None when it is missing, damaged or not from this job."""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            body = json.dumps(data["tables"], sort_keys=True)
            return data["tables"] if hmac.compare_digest(self._mac(body, secret), data["mac"]) else None
        except (OSError, ValueError, KeyError, TypeError):
            return None

    @staticmethod
    def _mac(body: str, secret: bytes) -> str:
        return hmac.new(secret, b"evidence file\x00" + body.encode(), hashlib.sha256).hexdigest()

    def delete(self) -> None:
        self.path.unlink(missing_ok=True)


def _comparable(value: Any, column: Column | None) -> str:
    """Texts the server's collation treats as equal become equal. In doubt they count as equal."""
    text = _canonical(value)
    collation = (column.collation if column else "").lower()
    if "_ci" in collation:
        text = text.casefold()
    if "_ai" in collation or ("utf8" in collation and "_ci" in collation and "_as" not in collation):
        text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return text


class KeyCheck:
    """Would the masked values of one unique key collide, at the end or on the way there?

    Fingerprints go to a private temporary database file, so memory stays bounded.
    """

    def __init__(self, key: UniqueKey, columns: Sequence[Column | None], engine: str, secret: bytes) -> None:
        self.key, self.columns, self.engine, self.secret = key, columns, engine, secret[:32]
        self.duplicates = 0
        self.db = sqlite3.connect("")
        self.db.execute("PRAGMA journal_mode = OFF")
        self.db.execute("CREATE TABLE old (d BLOB PRIMARY KEY) WITHOUT ROWID")
        self.db.execute("CREATE TABLE new (d BLOB PRIMARY KEY, changed INTEGER) WITHOUT ROWID")

    def _digest(self, values: Sequence[Any]) -> bytes | None:
        missing = [x is None or (x == "" and self.engine == "oracle") for x in values]
        if any(missing) and not self.key.nulls_equal and (self.engine != "oracle" or all(missing)):
            return None  # NULLs never collide here
        text = "\x1f".join("\x00null" if gone else _comparable(x, c)
                           for x, c, gone in zip(values, self.columns, missing, strict=True))
        return hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16, key=self.secret).digest()

    def add(self, pairs: Sequence[tuple[Sequence[Any], Sequence[Any]]]) -> None:
        """``(old key, new key)`` of some rows."""
        marks = [(self._digest(old), self._digest(new)) for old, new in pairs]
        self.db.executemany("INSERT OR IGNORE INTO old VALUES (?)", [(o,) for o, _ in marks if o])
        fresh = [(n, int(n != o)) for o, n in marks if n]
        before = self.db.total_changes
        self.db.executemany("INSERT OR IGNORE INTO new VALUES (?, ?)", fresh)
        self.duplicates += len(fresh) - (self.db.total_changes - before)

    def close(self) -> tuple[int, int]:
        """``(equal keys at the end, new keys that another row still holds when they are written)``."""
        passing = self.db.execute("SELECT COUNT(*) FROM new JOIN old USING (d) WHERE new.changed = 1").fetchone()[0]
        self.db.close()
        return self.duplicates, passing
