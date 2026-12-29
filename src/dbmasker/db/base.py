"""Common adapter behaviour.

SQL is written with the ``PH`` sentinel as parameter placeholder; each driver
converts it to its own paramstyle in :meth:`Adapter._render`.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator, Sequence
from typing import Any

from dbmasker.db.checks import BLOCK, NOT_APPLICABLE, PASS, UNKNOWN, Capability, Identity
from dbmasker.errors import safe_error
from dbmasker.models import Column, ConnectionConfig, ForeignKeyRef, ServerInfo, Table

log = logging.getLogger("dbmasker.db")

PH = "\x00"
CHECKPOINT_TABLE = "dbmasker_checkpoint"
TEMP_KEY_COLUMN = "dbmasker_rid"
PREVIEW_CHARS = 300


class Adapter(ABC):
    engine: str = ""
    #: True when a key-less table can be masked by streaming a row id in one transaction.
    supports_row_id_stream = False
    #: True when a temporary identity column can be added to key-less tables.
    supports_temp_key = False
    #: Column kinds that round-trip exactly and can drive keyset pagination.
    key_kinds = ("int", "decimal", "string", "uuid", "date", "datetime", "binary")

    def __init__(self, config: ConnectionConfig) -> None:
        self.config = config
        self.conn: Any = None

    # -- connection ---------------------------------------------------------
    @abstractmethod
    def connect(self) -> None: ...

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:  # closing a broken connection must never raise
                log.debug("close failed", exc_info=True)
            self.conn = None

    def __enter__(self) -> Adapter:
        self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def commit(self) -> None:
        self.conn.commit()

    def rollback(self) -> None:
        if self.conn is None:
            return
        try:
            self.conn.rollback()
        except Exception:
            log.debug("rollback failed", exc_info=True)

    def set_lock_timeout(self, seconds: int) -> None:  # noqa: B027
        """Do not wait forever on locked rows."""

    # -- execution ------------------------------------------------------------
    def _render(self, sql: str, has_params: bool) -> str:
        if not has_params:
            return sql.replace(PH, "%s")
        return sql.replace("%", "%%").replace(PH, "%s")

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[tuple]:
        cursor = self.conn.cursor()
        try:
            if params:
                cursor.execute(self._render(sql, True), tuple(params))
            else:
                cursor.execute(self._render(sql, False))
            return [tuple(row) for row in cursor.fetchall()]
        finally:
            cursor.close()

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        cursor = self.conn.cursor()
        try:
            if params:
                cursor.execute(self._render(sql, True), tuple(params))
            else:
                cursor.execute(self._render(sql, False))
            return cursor.rowcount
        finally:
            cursor.close()

    def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        if not rows:
            return
        cursor = self.conn.cursor()
        try:
            cursor.executemany(self._render(sql, True), [tuple(r) for r in rows])
        finally:
            cursor.close()

    # -- identifiers ----------------------------------------------------------
    @abstractmethod
    def quote(self, identifier: str) -> str: ...

    def qualified(self, schema: str, table: str) -> str:
        return f"{self.quote(schema)}.{self.quote(table)}"

    def _read_expr(self, table: Table, column: str) -> str:
        """How to select a column: documents are always read as text."""
        return self.quote(column)

    def _select_list(self, table: Table, columns: Sequence[str]) -> str:
        return ", ".join(self._read_expr(table, c) for c in columns)

    def _value_mark(self, table: Table, column: str) -> str:
        return PH

    # -- metadata -------------------------------------------------------------
    @abstractmethod
    def server_info(self) -> ServerInfo: ...

    @abstractmethod
    def list_tables(self, schemas: Sequence[str] | None = None) -> list[Table]:
        """User tables with columns, keys, foreign keys, triggers and row estimates."""

    @abstractmethod
    def sample_rows(self, table: Table, columns: Sequence[str], limit: int) -> list[tuple]: ...

    # -- sampling from the whole table ---------------------------------------------
    def partitions(self, table: Table) -> list[str]:
        """Sources, in catalog order, that each read one partition."""
        return []

    def _sample_source(self, table: Table, columns: Sequence[str], source: str, where: str, order: str,
                       limit: int) -> list[tuple]:
        select_list = self._select_list(table, columns)
        if order:
            return self.query(self._limit_sql(select_list, source, where, order, limit))
        return self.query(self._first_rows_sql(select_list, source if not where else f"{source} WHERE {where}", limit))

    def sample_regions(self, table: Table, columns: Sequence[str], limit: int) -> tuple[list[tuple], str]:
        """``(rows, how they were chosen)``: the same rows each time, from old and new parts alike."""
        source = self.qualified(table.schema, table.name)
        try:
            parts = self.partitions(table) if table.partitioned else []
            if parts:
                chosen = _spread(parts, 32)
                each = max(1, limit // len(chosen))
                rows = [row for part in chosen for row in self._sample_source(table, columns, part, "", "", each)]
                return rows, f"{len(chosen)} of {len(parts)} partitions"
            lead = self._leading_key(table)
            if lead is None or table.row_estimate and table.row_estimate <= limit:
                return self.sample_rows(table, columns, limit), "first rows"
            name = self.quote(lead.name)
            if lead.kind == "int":
                low, high = self.query(f"SELECT MIN({name}), MAX({name}) FROM {source}")[0]
                if low is None:
                    return [], "empty"
                low, high = int(low), int(high)
                # the key is read once: listed twice, ORDER BY would be ambiguous
                known = lead.name in columns
                names = list(columns) if known else [lead.name, *columns]
                at = names.index(lead.name)
                starts = sorted({low + (high - low) * i // 8 for i in range(8)})
                rows, seen, each = [], None, max(1, limit // 8)
                for start in starts:
                    if seen is not None and start <= seen:
                        continue
                    found = self._sample_source(table, names, source, f"{name} >= {start}", name, each)
                    seen = int(found[-1][at]) if found else high
                    rows += found
                rows += self._sample_source(table, names, source, f"{name} > {seen}", f"{name} DESC", each)
                return rows if known else [r[1:] for r in rows], f"{len(starts)} key regions and the last rows"
            half = max(1, limit // 2)
            return (self._sample_source(table, columns, source, "", name, half)
                    + self._sample_source(table, columns, source, "", f"{name} DESC", half)), "both ends of the key"
        finally:
            self.rollback()

    def _leading_key(self, table: Table) -> Column | None:
        """First column of a usable unique key: ordering by it can use the index."""
        for key in sorted(table.unique_keys, key=lambda k: (not k.primary, len(k.columns), k.name)):
            column = table.column(key.columns[0])
            if column is not None and column.kind in self.key_kinds and not column.nullable:
                return column
        return None

    def sample_filled(self, table: Table, columns: Sequence[str], limit: int) -> list[tuple]:
        """Rows in which at least one of these columns is not NULL. May read the whole table once."""
        where = " OR ".join(f"{self.quote(c)} IS NOT NULL" for c in columns)
        try:
            return self._sample_source(table, columns, self.qualified(table.schema, table.name), f"({where})", "",
                                       limit)
        finally:
            self.rollback()

    def _prefix_expr(self, table: Table, column: str, chars: int) -> str:
        """Start of a long value, cut by the server so that large documents are never transferred."""
        name = self.quote(column)
        return f"LEFT({name}, {int(chars)})"

    def preview_rows(self, table: Table, limit: int) -> list[tuple]:
        """First rows of every column for display; binary and exotic types become a short note."""
        parts = []
        for c in table.columns:
            if c.kind in ("binary", "other"):
                label = c.data_type.replace("'", "")
                parts.append(f"CASE WHEN {self.quote(c.name)} IS NULL THEN NULL ELSE '<{label}>' END "
                             f"AS {self.quote(c.name)}")
            elif c.kind in ("json", "xml") or (c.kind == "string" and (c.max_length or 10**9) > 4000):
                parts.append(f"{self._prefix_expr(table, c.name, PREVIEW_CHARS)} AS {self.quote(c.name)}")
            else:
                parts.append(self._read_expr(table, c.name))
        try:
            return self.query(self._first_rows_sql(
                ", ".join(parts), self.qualified(table.schema, table.name), limit))
        finally:
            self.rollback()

    def _first_rows_sql(self, select_list: str, source: str, limit: int) -> str:
        return f"SELECT {select_list} FROM {source} LIMIT {int(limit)}"

    def count_rows(self, schema: str, table: str) -> int:
        return int(self.query(f"SELECT COUNT(*) FROM {self.qualified(schema, table)}")[0][0])

    # -- identity and safety ------------------------------------------------------
    def identity(self) -> Identity:
        """Who answered. Reads only; anything unreadable is listed in ``unknown``."""
        return Identity(self.engine, unknown=["identity"])

    # -- what the desktop application shows ---------------------------------------
    def compatibility(self) -> tuple[bool, str]:
        """``(needs attention, how this driver fits this server)``."""
        return False, "supported"

    def server_facts(self) -> dict[str, str]:
        """Further facts about the server. Whatever cannot be read is left out."""
        found = {}
        for name, sql in self._facts:
            try:
                rows = self.query(sql)
                if rows and rows[0][0] is not None:
                    found[name] = str(rows[0][0])
            except Exception as exc:
                log.debug("%s is not readable: %s", name, type(exc).__name__)
            self.rollback()
        return found

    _facts: tuple[tuple[str, str], ...] = ()

    def update_rights(self, tables: Sequence[Table]) -> tuple[int | None, int]:
        """``(tables this account may update, tables it may not)``; None when the server cannot say."""
        return None, 0

    def table_facts(self, schemas: Sequence[str] | None = None) -> dict[tuple[str, str], tuple[int | None, str]]:
        """``(schema, table) -> (size in bytes, date of the last statistics)``."""
        return {}

    def views(self, schemas: Sequence[str] | None = None) -> list[tuple[str, str, str]]:
        """``(schema, name, "view" or "materialized view")``."""
        return []

    def _index_rows(self, table: Table) -> list[tuple]:
        """``(index, unique, column)`` in key order."""
        return []

    def table_objects(self, table: Table) -> dict[str, list[str]]:
        """Indexes and partitions of one table, for display."""
        found: dict[str, list[str]] = {}
        for name, unique, column in self._index_rows(table):
            label = f"{name}{' (unique)' if unique else ''}"
            found.setdefault(label, []).append(str(column or "expression"))
        parts = self.partitions(table) if table.partitioned else []
        self.rollback()
        return {"indexes": [f"{k}: {', '.join(c)}" for k, c in found.items()], "partitions": parts,
                "triggers": list(table.triggers)}

    def denied_tables(self, schemas: Sequence[str] | None = None) -> list[tuple[str, str]]:
        """Tables the catalog shows although this account may not read them."""
        return []

    def visibility_checks(self) -> list:
        """Callables ``(table) -> Capability``: do we see every row, with its real values?"""
        return []

    def write_checks(self) -> list:
        """Callables ``(table, columns) -> Capability``: is it safe to change the table?"""
        return []

    def database_checks(self) -> list:
        """Callables ``() -> Capability`` about the whole database."""
        return []

    def _checked(self, check, *args: Any) -> Capability:
        table = args[0].full_name if args else ""
        try:
            result = check(*args)
        except Exception as exc:
            name = check.__name__.removeprefix("_check_")
            result = Capability(name, UNKNOWN, f"could not be checked: {safe_error(exc)}",
                                acknowledgeable=name not in self.mandatory_checks)
        self.rollback()
        result.table = table
        return result

    #: Never acceptable, whatever the operator says: masking would be incomplete or not atomic.
    mandatory_checks = ("row_visibility", "read_masking", "encryption", "storage_engine", "partition_key",
                        "inheritance")

    def visibility(self, table: Table) -> list[Capability]:
        return [self._checked(check, table) for check in self.visibility_checks()]

    def capabilities(self, items: Sequence[tuple[Table, Sequence[str]]]) -> list[Capability]:
        found = [self._checked(check) for check in self.database_checks()]
        for table, columns in items:
            found += self.visibility(table)
            found += [self._checked(check, table, columns) for check in self.write_checks()]
        return found

    def _found(self, check: str, names: Sequence[str], problem: str, fine: str) -> Capability:
        """BLOCK naming the objects when there are any, otherwise PASS."""
        if not names:
            return Capability(check, PASS, fine)
        return Capability(check, BLOCK, f"{problem}: {', '.join(sorted(set(names)))}",
                          acknowledgeable=check not in self.mandatory_checks)

    def _check_triggers(self, table: Table, columns: Sequence[str]) -> Capability:
        return self._found("triggers", table.triggers,
                           "UPDATE triggers may copy original values elsewhere, disable them on the copy",
                           "no enabled UPDATE trigger")

    def _check_partition_key(self, table: Table, columns: Sequence[str]) -> Capability:
        if not table.partitioned:
            return Capability("partition_key", NOT_APPLICABLE, "not partitioned")
        return self._found("partition_key", [c for c in columns if c in table.partition_columns],
                           "masking a partition key moves rows between partitions", "no partition key is masked")

    # -- indirect copies --------------------------------------------------------
    def copy_checks(self) -> list:
        """Callables ``(schema, table, columns) -> warnings`` about other places holding the values."""
        return []

    # -- foreign keys -----------------------------------------------------------
    @abstractmethod
    def _foreign_key_rows(self) -> list[tuple]:
        """``(schema, table, constraint, column, ref_schema, ref_table, ref_column)`` in order."""

    def foreign_keys(self) -> list[ForeignKeyRef]:
        """Every enforced foreign key visible to this user, whatever its schema."""
        found: dict[tuple[str, str, str], ForeignKeyRef] = {}
        for schema, table, name, column, ref_schema, ref_table, ref_column in self._foreign_key_rows():
            fk = found.setdefault(
                (schema, table, name), ForeignKeyRef(schema, table, name, [], ref_schema, ref_table, [])
            )
            fk.columns.append(column)
            fk.ref_columns.append(ref_column)
        self.rollback()
        return list(found.values())

    def suspend_statement(self, fk: ForeignKeyRef) -> tuple[str, str]:
        """``(suspend, restore)`` SQL. Empty strings when no schema change is needed."""
        return "", ""

    def constraint_state(self, fk: ForeignKeyRef) -> list[str]:
        """Enabled, validated and trusted flags, to be found unchanged after the job."""
        return []

    def constraint_active(self, fk: ForeignKeyRef) -> bool:
        return True

    def allow_reference_updates(self) -> None:  # noqa: B027
        """Session setting that lets linked columns be updated one table at a time."""

    def count_orphans(self, fk: ForeignKeyRef) -> int:
        join = " AND ".join(
            f"p.{self.quote(r)} = c.{self.quote(c)}"
            for c, r in zip(fk.columns, fk.ref_columns, strict=True)
        )
        filled = " AND ".join(f"c.{self.quote(c)} IS NOT NULL" for c in fk.columns)
        sql = (
            f"SELECT COUNT(*) FROM {self.qualified(fk.schema, fk.table)} c WHERE {filled} AND NOT EXISTS "
            f"(SELECT 1 FROM {self.qualified(fk.ref_schema, fk.ref_table)} p WHERE {join})"
        )
        return int(self.query(sql)[0][0])

    # -- whole-column checks ----------------------------------------------------
    def _stream_cursor(self) -> Any:
        return self.conn.cursor()

    def stream_column(self, table: Table, column: str, size: int) -> Iterator[list[Any]]:
        for rows in self.stream_columns(table, [column], size):
            yield [row[0] for row in rows]

    def stream_columns(self, table: Table, columns: Sequence[str], size: int) -> Iterator[list[tuple]]:
        """All rows of some columns in bounded memory. The connection is busy until it ends."""
        cursor = self._stream_cursor()
        try:
            select_list = self._select_list(table, columns)
            cursor.execute(f"SELECT {select_list} FROM {self.qualified(table.schema, table.name)}")
            while True:
                rows = cursor.fetchmany(size)
                if not rows:
                    return
                yield [tuple(row) for row in rows]
        finally:
            try:
                cursor.close()
            except Exception:
                log.debug("cursor close failed", exc_info=True)

    def values_present(self, table: Table, column: str, values: Sequence[Any]) -> list[Any]:
        if not values:
            return []
        marks = ", ".join(self._key_mark(table, column) for _ in values)
        name = self.quote(column)
        sql = f"SELECT {name} FROM {self.qualified(table.schema, table.name)} WHERE {name} IN ({marks})"
        return [row[0] for row in self.query(sql, values)]

    def count_not_null(self, table: Table, column: str) -> int:
        return int(self.query(
            f"SELECT COUNT({self.quote(column)}) FROM {self.qualified(table.schema, table.name)}"
        )[0][0])

    # -- keyset batching --------------------------------------------------------
    def _key_mark(self, table: Table, column: str) -> str:
        """Placeholder for a key value compared with ``column``."""
        return PH

    def _after_clause(
        self, table: Table, key_cols: Sequence[str], last_key: Sequence[Any]
    ) -> tuple[str, list[Any]]:
        """``key > last_key`` for composite keys, in an index friendly form."""
        quoted = [self.quote(c) for c in key_cols]
        marks = [self._key_mark(table, c) for c in key_cols]
        parts, params = [], []
        for i, col in enumerate(quoted):
            terms = [f"{quoted[j]} = {marks[j]}" for j in range(i)] + [f"{col} > {marks[i]}"]
            params.extend(list(last_key[:i]) + [last_key[i]])
            parts.append("(" + " AND ".join(terms) + ")")
        return "(" + " OR ".join(parts) + ")", params

    def _upto_clause(
        self, table: Table, key_cols: Sequence[str], bound: Sequence[Any]
    ) -> tuple[str, list[Any]]:
        """``key <= bound``. The leading column is repeated on its own so an index scan can stop there."""
        quoted = [self.quote(c) for c in key_cols]
        marks = [self._key_mark(table, c) for c in key_cols]
        if len(quoted) == 1:
            return f"{quoted[0]} <= {marks[0]}", [bound[0]]
        parts, params = [], [bound[0]]
        for i, col in enumerate(quoted):
            last = i == len(quoted) - 1
            terms = [f"{quoted[j]} = {marks[j]}" for j in range(i)] + [f"{col} {'<=' if last else '<'} {marks[i]}"]
            params.extend([*bound[:i], bound[i]])
            parts.append("(" + " AND ".join(terms) + ")")
        return f"({quoted[0]} <= {marks[0]} AND (" + " OR ".join(parts) + "))", params

    def _key_offset_sql(self, select_list: str, source: str, where: str, order: str, skip: int) -> str:
        where_sql = f" WHERE {where}" if where else ""
        return f"SELECT {select_list} FROM {source}{where_sql} ORDER BY {order} LIMIT 1 OFFSET {int(skip)}"

    def key_after(
        self, table: Table, key_cols: Sequence[str], last_key: Sequence[Any] | None, skip: int
    ) -> tuple | None:
        """The key that follows ``last_key`` after skipping ``skip`` rows; None past the end."""
        columns = ", ".join(self.quote(c) for c in key_cols)
        where, params = ("", []) if last_key is None else self._after_clause(table, key_cols, last_key)
        rows = self.query(
            self._key_offset_sql(columns, self.qualified(table.schema, table.name), where, columns, skip), params
        )
        return rows[0] if rows else None

    def _limit_sql(self, select_list: str, source: str, where: str, order: str, limit: int) -> str:
        where_sql = f" WHERE {where}" if where else ""
        return f"SELECT {select_list} FROM {source}{where_sql} ORDER BY {order} LIMIT {int(limit)}"

    def fetch_batch(
        self,
        table: Table,
        key_cols: Sequence[str],
        columns: Sequence[str],
        last_key: Sequence[Any] | None,
        size: int,
        upto: Sequence[Any] | None = None,
    ) -> list[tuple]:
        """Next ``size`` rows ordered by key, not beyond ``upto``, as ``(*key, *columns)``."""
        select_list = self._select_list(table, [*key_cols, *columns])
        where, params = ("", []) if last_key is None else self._after_clause(table, key_cols, last_key)
        if upto is not None:
            end, end_params = self._upto_clause(table, key_cols, upto)
            where = f"{where} AND {end}" if where else end
            params = [*params, *end_params]
        order = ", ".join(self.quote(c) for c in key_cols)
        sql = self._limit_sql(select_list, self.qualified(table.schema, table.name), where, order, size)
        return self.query(sql, params)

    def update_batch(
        self,
        table: Table,
        key_cols: Sequence[str],
        columns: Sequence[str],
        rows: Sequence[tuple[tuple, tuple]],
    ) -> None:
        """Apply ``rows`` of ``(key_values, new_values)``; caller owns the transaction."""
        sets = ", ".join(f"{self.quote(c)} = {self._value_mark(table, c)}" for c in columns)
        where = " AND ".join(f"{self.quote(c)} = {PH}" for c in key_cols)
        sql = f"UPDATE {self.qualified(table.schema, table.name)} SET {sets} WHERE {where}"
        self.execute_many(sql, [(*new, *key) for key, new in rows])

    # -- key-less tables --------------------------------------------------------
    def stream_row_ids(
        self, table: Table, columns: Sequence[str], size: int
    ) -> Iterator[list[tuple[tuple, tuple]]]:
        """Yield batches of ``(row_id, values)`` from a single read-consistent cursor."""
        raise NotImplementedError

    def update_by_row_id(
        self, table: Table, columns: Sequence[str], rows: Sequence[tuple[tuple, tuple]]
    ) -> None:
        raise NotImplementedError

    def add_temp_key(self, table: Table) -> None:
        raise NotImplementedError

    def drop_temp_key(self, table: Table) -> None:
        raise NotImplementedError

    def has_column(self, schema: str, table: str, column: str) -> bool:
        rows = self.query(
            f"SELECT COUNT(*) FROM information_schema.columns "
            f"WHERE table_schema = {PH} AND table_name = {PH} AND column_name = {PH}",
            (schema, table, column),
        )
        return rows[0][0] > 0

    # -- checkpoints --------------------------------------------------------------
    @abstractmethod
    def default_schema(self) -> str: ...

    @abstractmethod
    def table_exists(self, schema: str, table: str) -> bool: ...

    def _checkpoint_ddl(self, name: str) -> str:
        return (
            f"CREATE TABLE {name} (job_id VARCHAR(40) NOT NULL, table_name VARCHAR(300) NOT NULL, "
            "state VARCHAR(4000), PRIMARY KEY (job_id, table_name))"
        )

    def _checkpoint_name(self) -> str:
        return self.qualified(self.default_schema(), self.fold(CHECKPOINT_TABLE))

    def fold(self, identifier: str) -> str:
        """Server-side case folding for the identifiers this tool creates itself."""
        return identifier

    def ensure_checkpoint_table(self) -> None:
        if not self.table_exists(self.default_schema(), self.fold(CHECKPOINT_TABLE)):
            try:
                self.execute(self._checkpoint_ddl(self._checkpoint_name()))
                self.commit()
            except Exception:
                self.rollback()
                # another worker may have created it meanwhile
                if not self.table_exists(self.default_schema(), self.fold(CHECKPOINT_TABLE)):
                    raise

    def load_checkpoint(self, job_id: str, table_name: str) -> str | None:
        rows = self.query(
            f"SELECT state FROM {self._checkpoint_name()} WHERE job_id = {PH} AND table_name = {PH}",
            (job_id, table_name),
        )
        return rows[0][0] if rows else None

    def save_checkpoint(self, job_id: str, table_name: str, state: str) -> None:
        """Upsert inside the current transaction, so data and progress commit together."""
        updated = self.execute(
            f"UPDATE {self._checkpoint_name()} SET state = {PH} WHERE job_id = {PH} AND table_name = {PH}",
            (state, job_id, table_name),
        )
        if updated == 0:
            self.execute(
                f"INSERT INTO {self._checkpoint_name()} (job_id, table_name, state) VALUES ({PH}, {PH}, {PH})",
                (job_id, table_name, state),
            )

    def delete_checkpoints(self, job_id: str) -> None:
        self.execute(f"DELETE FROM {self._checkpoint_name()} WHERE job_id = {PH}", (job_id,))
        self.commit()

    def pending_checkpoints(self) -> list[tuple[str, str, str]]:
        if not self.table_exists(self.default_schema(), self.fold(CHECKPOINT_TABLE)):
            return []
        return [
            (r[0], r[1], r[2])
            for r in self.query(f"SELECT job_id, table_name, state FROM {self._checkpoint_name()}")
        ]

    # -- errors -----------------------------------------------------------------
    @abstractmethod
    def is_transient(self, exc: BaseException) -> bool:
        """Lost connection, deadlock or lock timeout: safe to reconnect and retry."""

    def _raise_if_lost(self, exc: BaseException) -> None:
        """A lost connection says nothing about rights: the caller must see it and may try again."""
        if self.is_transient(exc):
            raise exc

    def post_mask_advice(self) -> list[str]:
        return []


def _spread(items: list[str], count: int) -> list[str]:
    """At most ``count`` items, evenly chosen and always with the first and the last."""
    if len(items) <= count:
        return items
    return [items[i * (len(items) - 1) // (count - 1)] for i in range(count)]


def build_tables(
    column_rows: Sequence[tuple[str, str, Column]],
    key_rows: Sequence[tuple[str, str, str, bool, str]],
    fk_rows: Sequence[tuple[str, str, str, str, str, str, str]],
    trigger_rows: Sequence[tuple[str, str, str]],
    stat_rows: Sequence[tuple[str, str, int]],
) -> list[Table]:
    """Assemble catalog result sets (rows must be ordered by column position)."""
    from dbmasker.models import ForeignKey, UniqueKey

    tables: dict[tuple[str, str], Table] = {}
    for schema, name, column in column_rows:
        tables.setdefault((schema, name), Table(schema, name)).columns.append(column)

    keys: dict[tuple[str, str, str], UniqueKey] = {}
    for schema, name, key_name, primary, column in key_rows:
        if (schema, name) not in tables:
            continue
        ident = (schema, name, key_name)
        if ident not in keys:
            keys[ident] = UniqueKey(key_name, [], bool(primary))
            tables[(schema, name)].unique_keys.append(keys[ident])
        keys[ident].columns.append(column)

    fks: dict[tuple[str, str, str], ForeignKey] = {}
    for schema, name, fk_name, column, ref_schema, ref_table, ref_column in fk_rows:
        if (ref_schema, ref_table) in tables:
            tables[(ref_schema, ref_table)].referenced_columns.add(ref_column)
        if (schema, name) not in tables:
            continue
        ident = (schema, name, fk_name)
        if ident not in fks:
            fks[ident] = ForeignKey(fk_name, [], ref_schema, ref_table, [])
            tables[(schema, name)].foreign_keys.append(fks[ident])
        fks[ident].columns.append(column)
        fks[ident].ref_columns.append(ref_column)

    for schema, name, trigger in trigger_rows:
        if (schema, name) in tables:
            tables[(schema, name)].triggers.append(trigger)
    for schema, name, estimate in stat_rows:
        if (schema, name) in tables:
            tables[(schema, name)].row_estimate = max(int(estimate or 0), 0)

    return [t for k, t in sorted(tables.items()) if t.name.lower() != CHECKPOINT_TABLE]
