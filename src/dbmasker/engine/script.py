"""A masking plan as an SQL script that a DBA runs by hand.

The script uses only functions of the database itself, so its values differ from those of the application. The key is
never written into the file: the server creates it for the session, or the DBA types it (Oracle). Whatever cannot be
done safely in plain SQL is left out and named, in the result and at the top of the script.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

from dbmasker import __version__
from dbmasker.masking import lists
from dbmasker.masking.methods import METHODS, MaskingError, default_params
from dbmasker.models import ENGINES, Column, MaskPlan, MaskRule, Table

MAX_LIST = 50  # longer lists make unreadable statements
BIG_TABLE = 1_000_000
NEEDS_APP = {
    "document": "fields inside JSON or XML documents need the application",
    "text_scrub": "free text needs the application",
}
SIMPLER = {
    "credit_card": "the check digit is not valid", "iban": "the check digits are not valid",
    "tckn": "the check digits are not valid", "check_id": "the check digit is not valid",
    "format_preserving": "digits stay digits, other values become letters and digits of the same length",
    "phone": "separators are removed", "msisdn": "separators are removed",
}
UNIQUE_SAFE = ("hash", "email")


class NotPossible(Exception):
    """This rule cannot be written as SQL. The text says why."""


@dataclass
class Script:
    text: str
    columns: int = 0
    tables: int = 0
    missing: list[tuple[str, str]] = field(default_factory=list)  # (schema.table.column, reason)


def _comment(text: str) -> str:
    return re.sub(r"\s+", " ", text)


class Dialect:
    engine = ""
    left, right = '"', '"'

    def __init__(self, version: int = 0) -> None:
        self.version = version

    def name(self, identifier: str) -> str:
        return self.left + identifier.replace(self.right, self.right * 2) + self.right

    def text(self, value: str) -> str:
        return "'" + value.replace("'", "''") + "'"

    def join(self, *parts: str) -> str:
        return " || ".join(parts)

    def sub(self, x: str, start: str | int, count: str | int) -> str:
        return f"SUBSTR({x}, {start}, {count})"

    def length(self, x: str) -> str:
        return f"LENGTH({x})"

    def mod(self, x: str, n: int) -> str:
        return f"MOD({x}, {n})"

    def digits(self, h: str) -> str:
        return f"TRANSLATE({h}, 'abcdef', '012345')"

    def larger(self, a: str, b: str) -> str:
        return f"GREATEST({a}, {b})"

    def usable(self, column: Column) -> None:
        """Raise when hashing this type is not possible."""

    def key_ready(self) -> str:
        """A condition that is false when the session lost its key: without it values would become NULL."""
        return ""


class PostgreSQL(Dialect):
    engine = "postgresql"

    def plain(self, c: str, kind: str) -> str:
        return f"to_char({c}, 'YYYY-MM-DD')" if kind in ("date", "datetime") else f"{c}::text"

    def hash(self, domain: str, x: str) -> str:
        return (f"encode(sha256(convert_to(current_setting('dbmasker.mask_key') || {self.text('|' + domain + '|')} || {x}, "
                "'UTF8')), 'hex')")

    def number(self, h: str) -> str:
        return f"('x' || substr({h}, 1, 8))::bit(32)::bigint"

    def mod(self, x: str, n: int) -> str:
        return f"MOD({x}, {n})::int"

    def digits(self, h: str) -> str:
        return f"translate({h}, 'abcdef', '012345')"

    def all_digits(self, x: str) -> str:
        return f"{x} ~ '^[0-9]+$'"

    def repeat(self, char: str, count: str) -> str:
        return f"repeat({self.text(char)}, {count})"

    def last(self, x: str, count: int) -> str:
        return f"right({x}, {count})"

    def to_number(self, x: str, column: Column) -> str:
        return f"({x})::numeric"

    def shift(self, c: str, days: str, kind: str) -> str:
        return f"{c} + ({days})::int" if kind == "date" else f"{c} + ({days}) * INTERVAL '1 day'"

    def year(self, c: str, kind: str) -> str:
        return f"date_trunc('year', {c})" + ("::date" if kind == "date" else "")

    def begin(self, database: str) -> str:
        return f"""\\set ON_ERROR_STOP on
SET lock_timeout = '30s';

DO $dbmasker$
BEGIN
    IF current_database() <> {self.text(database)} THEN
        RAISE EXCEPTION 'This script is for another database';
    END IF;
END
$dbmasker$;

-- A random key for this session only. Nobody can recompute the masked values afterwards.
SELECT set_config('dbmasker.mask_key', gen_random_uuid()::text || gen_random_uuid()::text, false) IS NOT NULL AS key_ready;
"""

    def transaction(self, update: str) -> str:
        return f"BEGIN;\n{update};\nCOMMIT;\n"

    def end(self) -> str:
        return "RESET dbmasker.mask_key;\n"

    run = "psql -h HOST -U USER -d DATABASE -f {file}      (PostgreSQL 13 or newer)"


class MySQL(Dialect):
    engine = "mysql"
    left = right = "`"

    def text(self, value: str) -> str:
        return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"

    def join(self, *parts: str) -> str:
        return f"CONCAT({', '.join(parts)})"

    def length(self, x: str) -> str:
        return f"CHAR_LENGTH({x})"

    def plain(self, c: str, kind: str) -> str:
        if kind in ("date", "datetime"):
            return f"DATE_FORMAT({c}, '%Y-%m-%d')"
        return f"CONVERT(CAST({c} AS CHAR) USING utf8mb4)"

    def hash(self, domain: str, x: str) -> str:
        return f"SHA2(CONCAT(@mask_key, {self.text('|' + domain + '|')}, {x}), 256)"

    def number(self, h: str) -> str:
        return f"CAST(CONV(SUBSTR({h}, 1, 8), 16, 10) AS SIGNED)"

    def digits(self, h: str) -> str:
        for old, new in zip("abcdef", "012345", strict=True):
            h = f"REPLACE({h}, '{old}', '{new}')"
        return h

    def all_digits(self, x: str) -> str:
        return f"{x} REGEXP '^[0-9]+$'"

    def repeat(self, char: str, count: str) -> str:
        return f"REPEAT({self.text(char)}, {count})"

    def last(self, x: str, count: int) -> str:
        return f"RIGHT({x}, {count})"

    def to_number(self, x: str, column: Column) -> str:
        return f"CAST({x} AS DECIMAL(65, 0))"

    def shift(self, c: str, days: str, kind: str) -> str:
        return f"DATE_ADD({c}, INTERVAL ({days}) DAY)"

    def year(self, c: str, kind: str) -> str:
        return f"MAKEDATE(YEAR({c}), 1)"

    def key_ready(self) -> str:
        return "@mask_key IS NOT NULL"

    def begin(self, database: str) -> str:
        return f"""SET NAMES utf8mb4;
SET SESSION sql_safe_updates = 0;
SET SESSION innodb_lock_wait_timeout = 30;

-- Stops with "Subquery returns more than 1 row" when this is another database.
SELECT IF(DATABASE() = {self.text(database)}, 'right database', (SELECT 1 UNION ALL SELECT 2)) AS target_check;

-- A random key for this session only. Nobody can recompute the masked values afterwards.
SET @mask_key = HEX(RANDOM_BYTES(32));
"""

    def transaction(self, update: str) -> str:
        return f"START TRANSACTION;\n{update};\nCOMMIT;\n"

    def end(self) -> str:
        return "SET @mask_key = NULL;\n"

    run = "mysql --skip-reconnect -h HOST -u USER -p DATABASE < {file}      (never with --force)"


class SQLServer(Dialect):
    engine = "mssql"
    left, right = "[", "]"

    def text(self, value: str) -> str:
        return "N'" + value.replace("'", "''") + "'"

    def join(self, *parts: str) -> str:
        return " + ".join(parts)

    def sub(self, x: str, start: str | int, count: str | int) -> str:
        return f"SUBSTRING({x}, {start}, {count})"

    def length(self, x: str) -> str:
        return f"LEN({x})"

    def mod(self, x: str, n: int) -> str:
        return f"({x} % {n})"

    def larger(self, a: str, b: str) -> str:
        return f"CASE WHEN {a} > {b} THEN {a} ELSE {b} END"

    def plain(self, c: str, kind: str) -> str:
        return f"CONVERT(nvarchar(10), {c}, 23)" if kind in ("date", "datetime") else f"RTRIM(CAST({c} AS nvarchar(4000)))"

    def usable(self, column: Column) -> None:
        if column.data_type.lower().split("(")[0] in ("text", "ntext", "image"):
            raise NotPossible(f"the type {column.data_type} needs the application")

    def hash(self, domain: str, x: str) -> str:
        return (f"LOWER(CONVERT(varchar(64), HASHBYTES('SHA2_256', CONTEXT_INFO() + CAST({self.text('|' + domain + '|')} + "
                f"{x} AS varbinary(7800))), 2))")

    def number(self, h: str) -> str:
        return f"CONVERT(bigint, CONVERT(varbinary(4), SUBSTRING({h}, 1, 8), 2))"

    def digits(self, h: str) -> str:
        for old, new in zip("abcdef", "012345", strict=True):
            h = f"REPLACE({h}, '{old}', '{new}')"
        return h

    def all_digits(self, x: str) -> str:
        return f"{x} NOT LIKE N'%[^0-9]%'"

    def repeat(self, char: str, count: str) -> str:
        return f"REPLICATE({self.text(char)}, {count})"

    def last(self, x: str, count: int) -> str:
        return f"RIGHT({x}, {count})"

    def to_number(self, x: str, column: Column) -> str:
        return f"CAST({x} AS decimal(38, 0))"

    def shift(self, c: str, days: str, kind: str) -> str:
        return f"DATEADD(day, {days}, {c})"

    def year(self, c: str, kind: str) -> str:
        return f"DATEFROMPARTS(YEAR({c}), 1, 1)"

    def key_ready(self) -> str:
        return "CONTEXT_INFO() IS NOT NULL"

    def begin(self, database: str) -> str:
        return f"""SET NOCOUNT OFF;
SET XACT_ABORT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS, ANSI_PADDING, ANSI_WARNINGS, ARITHABORT, CONCAT_NULL_YIELDS_NULL ON;
SET LOCK_TIMEOUT 30000;
GO
IF DB_NAME() <> {self.text(database)}
BEGIN
    RAISERROR(N'This script is for another database. Nothing is executed.', 16, 1);
    SET NOEXEC ON;
END
GO
-- A random key for this session only. Nobody can recompute the masked values afterwards.
DECLARE @mask_key varbinary(128) = CRYPT_GEN_RANDOM(64);
SET CONTEXT_INFO @mask_key;
GO
"""

    def transaction(self, update: str) -> str:
        return f"BEGIN TRANSACTION;\n{update};\nCOMMIT TRANSACTION;\nGO\n"

    def end(self) -> str:
        return "SET CONTEXT_INFO 0x;\nSET NOEXEC OFF;\nGO\n"

    run = "sqlcmd -b -S HOST -U USER -d DATABASE -i {file}      (SQL Server 2016 or newer; or open it in SSMS)"


class Oracle(Dialect):
    engine = "oracle"

    def plain(self, c: str, kind: str) -> str:
        return f"TO_CHAR({c}, 'YYYY-MM-DD')" if kind in ("date", "datetime") else f"RTRIM(TO_CHAR({c}))"

    def usable(self, column: Column) -> None:
        if "LOB" in column.data_type.upper() or column.data_type.upper().startswith("LONG"):
            raise NotPossible(f"the type {column.data_type} needs the application")

    def hash(self, domain: str, x: str) -> str:
        value = f":mask_key || {self.text('|' + domain + '|')} || {x}"
        if self.version and self.version < 12:
            return f"LOWER(RAWTOHEX(SYS.DBMS_CRYPTO.HASH(UTL_RAW.CAST_TO_RAW({value}), 3)))"
        return f"LOWER(RAWTOHEX(STANDARD_HASH({value}, 'SHA256')))"

    def number(self, h: str) -> str:
        return f"TO_NUMBER(SUBSTR({h}, 1, 8), 'xxxxxxxx')"

    def all_digits(self, x: str) -> str:
        return f"TRANSLATE({x}, 'x0123456789', 'x') IS NULL"

    def repeat(self, char: str, count: str) -> str:
        return f"RPAD({self.text(char)}, {count}, {self.text(char)})"

    def last(self, x: str, count: int) -> str:
        return f"SUBSTR({x}, -{count})"

    def to_number(self, x: str, column: Column) -> str:
        return f"TO_NUMBER({x})"

    def shift(self, c: str, days: str, kind: str) -> str:
        return f"{c} + NUMTODSINTERVAL({days}, 'DAY')"

    def year(self, c: str, kind: str) -> str:
        return f"TRUNC({c}, 'YYYY')"

    def key_ready(self) -> str:
        return ":mask_key IS NOT NULL"

    def begin(self, database: str) -> str:
        old = ("-- This version hashes with DBMS_CRYPTO. A DBA grants it once: GRANT EXECUTE ON SYS.DBMS_CRYPTO TO your_user;\n"
               if self.version and self.version < 12 else "")
        place = "DB_NAME" if self.version and self.version < 12 else "CON_NAME"
        return f"""{old}WHENEVER SQLERROR EXIT FAILURE ROLLBACK
SET VERIFY OFF
SET ECHO OFF
SET DEFINE ON
SET SQLBLANKLINES ON
-- Type a long random key. Keep it only as long as you need to repeat the same masking elsewhere.
ACCEPT mask_key CHAR PROMPT 'Masking key, 20 characters or more, without quotes: ' HIDE
VARIABLE mask_key VARCHAR2(200)
EXEC :mask_key := '&&mask_key'
UNDEFINE mask_key
SET DEFINE OFF

BEGIN
    IF UPPER(SYS_CONTEXT('USERENV', '{place}')) <> UPPER({self.text(database)}) THEN
        RAISE_APPLICATION_ERROR(-20001, 'This script is for another database');
    END IF;
    IF NVL(LENGTH(:mask_key), 0) < 20 THEN
        RAISE_APPLICATION_ERROR(-20002, 'The masking key is too short');
    END IF;
END;
/
"""

    def transaction(self, update: str) -> str:
        return f"{update};\nCOMMIT;\n"

    def end(self) -> str:
        return "EXEC :mask_key := NULL\n"

    run = "sqlplus USER@DATABASE @{file}      (SQL*Plus or SQLcl)"


DIALECTS = {d.engine: d for d in (PostgreSQL, MySQL, SQLServer, Oracle)}


class _Rule:
    """One column's expression."""

    def __init__(self, dialect: Dialect, column: Column, rule: MaskRule) -> None:
        self.d, self.column, self.rule = dialect, column, rule
        self.params = {**default_params(rule.method), **rule.params}
        self.c = dialect.name(column.name)
        self.domain = str(self.params.get("group") or f"{rule.method}:{rule.category}")

    def _int(self, key: str, default: int = 0) -> int:
        try:
            return max(0, int(self.params.get(key, default)))
        except (TypeError, ValueError) as exc:
            raise NotPossible(f"the parameter {key} is not a number") from exc

    def _decimal(self, key: str, default: int) -> str:
        try:
            number = Decimal(str(self.params.get(key, default)))
        except InvalidOperation as exc:
            raise NotPossible(f"the parameter {key} is not a number") from exc
        if not number.is_finite():
            raise NotPossible(f"the parameter {key} is not a number")
        return f"({number:f})"

    def _hash(self, x: str, part: str = "") -> str:
        return self.d.hash(self.domain + part, x)

    def _pick(self, values: list[str], x: str, part: str = "") -> str:
        """An entry of a list, cut out of one text of fixed width: the hash is calculated only once."""
        values = values[:MAX_LIST]
        if not values:
            raise NotPossible("the sample list is empty")
        width = max(map(len, values))
        if width * len(values) > 2000:
            raise NotPossible("the sample list is too long for a script")
        position = f"1 + {self.d.mod(self.d.number(self._hash(x, part)), len(values))} * {width}"
        return f"RTRIM({self.d.sub(self.d.text(''.join(v.ljust(width) for v in values)), position, width)})"

    def _fraction(self, x: str) -> str:
        return f"({self.d.number(self._hash(x))} / 4294967295.0)"

    def _cut(self, x: str) -> str:
        return self.d.sub(x, 1, self.column.max_length) if self.column.max_length else x

    def _no_marks(self, x: str) -> str:
        for mark in (" ", "-", "(", ")"):
            x = f"REPLACE({x}, {self.d.text(mark)}, {self.d.text('')})"
        return x

    def _tail(self, x: str, keep: int) -> str:
        """The first ``keep`` characters, then as many digits as there were characters."""
        d = self.d
        rest = d.larger(f"{d.length(x)} - {keep}", "0")
        return d.join(d.sub(x, 1, keep), d.sub(d.digits(self._hash(x)), 1, rest))

    def expression(self) -> str:
        column, method, d = self.column, self.rule.method, self.d
        kind = column.kind
        if method == "nullify":
            if not column.nullable:
                raise NotPossible("the column does not allow NULL")
            return "NULL"
        out = self._masked(method, kind)
        empty = f"{self.c} IS NULL"
        if kind == "string" and method != "fixed" and not (d.engine == "oracle"):
            empty += f" OR {self.c} = {d.text('')}"
        return f"CASE WHEN {empty} THEN {self.c} ELSE {out} END"

    def _masked(self, method: str, kind: str) -> str:
        d, c = self.d, self.c
        if method == "fixed":
            return self._fixed(kind)
        d.usable(self.column)
        if method == "date_year":
            return d.year(c, kind)
        x = d.plain(c, kind)
        if method == "date_shift":
            span = max(1, self._int("max_days", 365))
            number = d.number(self._hash(x))  # back or forward, never zero days
            days = f"({d.mod(number, 2)} * 2 - 1) * (1 + {d.mod(number, span)})"
            return d.shift(c, days, kind)
        if method in ("number_noise", "random_number"):
            if method == "number_noise":
                out = f"{c} * (1 + {self._decimal('percent', 20)} / 100.0 * (2 * {self._fraction(x)} - 1))"
            else:
                low, high = self._decimal("min", 0), self._decimal("max", 1000)
                out = f"{low} + ({high} - {low}) * {self._fraction(x)}"
            scale = 0 if kind == "int" else self.column.scale
            return out if kind == "float" or scale is None else f"ROUND({out}, {scale})"
        if kind in ("int", "decimal"):
            if kind == "decimal" and self.column.scale != 0:
                raise NotPossible("numbers with decimal places need another method, for example number_noise")
            return d.to_number(self._digits(method, d.plain(f"ABS({c})", kind)), self.column)
        return self._string(method, x)

    def _digits(self, method: str, x: str) -> str:
        """For numeric columns: a number with as many digits."""
        d = self.d
        if method == "custom_list":
            return self._string(method, x)
        if method in ("phone", "msisdn"):
            return self._phone(method, x)
        keep = {"credit_card": 6 if self.params.get("keep_bin", True) else 1}.get(method, self._int("keep_prefix"))
        if keep:
            return self._tail(x, keep)
        # a leading 1 keeps the number of digits and always fits the type
        return d.join(d.text("1"), d.sub(d.digits(self._hash(x)), 1, f"{d.length(x)} - 1"))

    def _phone(self, method: str, x: str) -> str:
        """The last seven digits are replaced. msisdn: all notations of one number stay the same subscriber."""
        d, x = self.d, self._no_marks(x)
        subscriber = d.sub(x, d.larger(f"{d.length(x)} - 8", "1"), 9) if method == "msisdn" else x
        head = d.sub(x, 1, d.larger(f"{d.length(x)} - 7", "0"))
        return d.join(head, d.sub(d.digits(self._hash(subscriber)), 1, 7))

    def _string(self, method: str, x: str) -> str:
        d, room = self.d, self.column.max_length
        if method == "hash":
            size = min(64, max(8, self._int("length", 32)), room or 64)
            return d.sub(self._hash(x), 1, size)
        if method == "email":
            domain = str(self.params.get("domain", "example.com")).lstrip("@")
            size = 24 if room is None else min(24, room - len(domain) - 1)
            if size < 8:
                raise NotPossible(f"the column is too short for an address at {domain}")
            return d.join(d.sub(self._hash(f"LOWER({x})"), 1, size), d.text(f"@{domain}"))
        if method == "redact":
            first, last = self._int("keep_first"), self._int("keep_last", 4)
            char = str(self.params.get("char", "*"))[:1] or "*"
            size = d.length(x)
            parts = [*([d.sub(x, 1, first)] if first else []), d.repeat(char, f"{size} - {first + last}"),
                     *([d.last(x, last)] if last else [])]
            return (f"CASE WHEN {size} <= {first + last} THEN {d.repeat(char, size)} ELSE "
                    f"{d.join(*parts) if len(parts) > 1 else parts[0]} END")
        if method in ("phone", "msisdn"):
            return self._phone(method, x)
        if method == "format_preserving":
            keep = self._int("keep_prefix")
            rest = d.larger(f"{d.length(x)} - {keep}", "0")
            other = d.sub(f"UPPER({self._hash(x)})", 1, rest)
            return (f"CASE WHEN {d.all_digits(x)} THEN {self._tail(x, keep) if keep else d.sub(d.digits(self._hash(x)), 1, rest)}"
                    f" ELSE {d.join(d.sub(x, 1, keep), other) if keep else other} END")
        if method == "credit_card":
            return self._tail(self._no_marks(x), 6 if self.params.get("keep_bin", True) else 1)
        if method == "iban":
            return self._tail(self._no_marks(x), 2)
        if method == "check_id":
            keep = self._int("keep_prefix")
            return self._tail(x, keep) if keep else d.sub(d.digits(self._hash(x)), 1, d.length(x))
        if method == "tckn":
            return d.join(d.text("1"), d.sub(d.digits(self._hash(x)), 1, 10))
        names = {"first_name": lists.FIRST_NAMES, "last_name": lists.LAST_NAMES, "city": lists.CITIES,
                 "company": lists.COMPANIES}
        if method in names:
            return self._cut(self._pick(names[method], x))
        if method == "full_name":
            return self._cut(d.join(self._pick(lists.FIRST_NAMES, x, "|f"), d.text(" "),
                                    self._pick(lists.LAST_NAMES, x, "|l")))
        if method == "address":
            return self._cut(d.join(self._pick([str(n) for n in range(1, 200, 4)], x, "|n"), d.text(" "),
                                    self._pick(lists.STREETS, x, "|s"), d.text(", "), self._pick(lists.CITIES, x, "|c")))
        if method == "custom_list":
            return self._cut(self._pick(lists.resolve(str(self.params.get("list", ""))), x))
        raise NotPossible(f"the method {method} needs the application")

    def _fixed(self, kind: str) -> str:
        from dbmasker.masking.methods import Masker

        value = Masker(self.rule, self.column, b"script")._constant()
        if kind == "string":
            return self.d.text(value)
        if kind in ("int", "decimal"):
            return f"{value:f}" if isinstance(value, Decimal) else str(value)
        text = value.isoformat(sep=" ") if isinstance(value, dt.datetime) else value.isoformat()
        if self.d.engine == "mssql":
            return self.d.text(text.replace(" ", "T"))
        return f"{'TIMESTAMP' if isinstance(value, dt.datetime) else 'DATE'} {self.d.text(text)}"


def _problem(table: Table | None, column: Column | None, rule: MaskRule) -> str:
    if table is None or column is None:
        return "the column is unknown: scan the database first"
    if column.generated:
        return "generated column"
    if column.name in table.referenced_columns or any(column.name in k.columns for k in table.foreign_keys):
        return "part of a foreign key: the application masks both sides together"
    if column.name in table.partition_columns:
        return "partition key"
    if rule.method not in METHODS or column.kind not in METHODS[rule.method].kinds:
        return f"the method {rule.method} does not fit the type {column.data_type}"
    return NEEDS_APP.get(rule.method, "")


def _table(d: Dialect, table: Table, chosen: list[tuple[MaskRule, str]]) -> str:
    notes = [f"-- {_comment(table.full_name)}, about {table.row_estimate:,} rows"]
    if table.row_estimate >= BIG_TABLE:
        notes.append("-- Large table: one statement needs a lot of undo or log space and holds its locks until COMMIT.")
    if table.triggers:
        notes.append(f"-- Triggers fire during the update and may copy originals: {_comment(', '.join(table.triggers))}")
    for rule, _ in chosen:
        if rule.method in SIMPLER:
            notes.append(f"-- {_comment(rule.column)}: {SIMPLER[rule.method]}")
        if rule.method not in UNIQUE_SAFE and any(rule.column in k.columns for k in table.unique_keys):
            notes.append(f"-- {_comment(rule.column)} is unique: two values may collide, then the update fails and nothing changes")
    ready = d.key_ready()
    some = " OR ".join(f"{d.name(rule.column)} IS NOT NULL" for rule, _ in chosen)
    update = (f"UPDATE {d.name(table.schema)}.{d.name(table.name)}\nSET " +
              ",\n    ".join(f"{d.name(rule.column)} = {sql}" for rule, sql in chosen) +
              f"\nWHERE ({some})" + (f"\n  AND {ready}" if ready else ""))
    return "\n".join(notes) + "\n" + d.transaction(update)


def generate(engine: str, database: str, plan: MaskPlan, tables: dict[tuple[str, str], Table], version: str = "",
             approved: bool = False, file: str = "masking.sql") -> Script:
    """``database`` is what the server calls itself: the script refuses to run elsewhere."""
    found = re.search(r"(\d+)\.", version)
    d = DIALECTS[engine](int(found[1]) if found else 0)
    script, parts = Script(""), []
    for planned in plan.tables:
        table = tables.get((planned.schema, planned.table))
        chosen: list[tuple[MaskRule, str]] = []
        for rule in planned.rules:
            column = table.column(rule.column) if table else None
            why = _problem(table, column, rule)
            if not why:
                try:
                    chosen.append((rule, _Rule(d, column, rule).expression()))
                except (NotPossible, MaskingError) as exc:
                    why = str(exc)
            if why:
                script.missing.append((f"{planned.full_name}.{rule.column}", why))
        if chosen:
            parts.append(_table(d, table, chosen))
            script.tables += 1
            script.columns += len(chosen)
    head = [
        f"DB Masker {__version__}: masking script for {ENGINES[engine]}, database {_comment(database)}",
        f"Created {dt.datetime.now():%Y-%m-%d %H:%M}. Plan: {'approved' if approved else 'NOT APPROVED, draft'}. "
        f"{script.columns} columns in {script.tables} tables.",
        "",
        "THIS CHANGES DATA AND CANNOT BE UNDONE. Run it on an isolated copy, never on production.",
        "Run:      " + d.run.format(file=_comment(file)),
        "Rollback: a failed table is rolled back by itself. After its COMMIT only a backup brings the originals back,",
        "          so make and test a backup first.",
        "Rerun:    not after an interruption. Finished tables would be masked twice, with another key. Restore the copy.",
        "",
        "Equal values get equal results inside one run. The values differ from those of the application, and nothing is",
        "verified, checkpointed or resumed. Scan the database again afterwards.",
    ]
    if script.missing:
        head += ["", f"NOT MASKED BY THIS SCRIPT ({len(script.missing)} columns):",
                 *(f"  {_comment(name)}: {_comment(why)}" for name, why in script.missing)]
    script.text = ("\n".join(f"-- {line}".rstrip() for line in head) + "\n\n" + d.begin(database) + "\n" +
                   "\n".join(parts) + "\n" + d.end())
    return script
