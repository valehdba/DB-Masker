"""PostgreSQL (14+) through psycopg 3."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

import psycopg

from dbmasker.db.base import PH, Adapter, build_tables
from dbmasker.models import Column, ForeignKeyRef, ServerInfo, Table

_KINDS = {
    "text": "string", "varchar": "string", "bpchar": "string", "name": "string", "citext": "string",
    "int2": "int", "int4": "int", "int8": "int",
    "numeric": "decimal", "float4": "float", "float8": "float", "money": "other",
    "date": "date", "timestamp": "datetime", "timestamptz": "datetime",
    "uuid": "uuid", "bytea": "binary", "bool": "bool", "json": "json", "jsonb": "json", "xml": "xml",
}
_INT_MAX = {"int2": 2**15 - 1, "int4": 2**31 - 1, "int8": 2**63 - 1}


_TEMP = "pg_temp.dbmasker_batch"


class PostgresAdapter(Adapter):
    engine = "postgresql"
    supports_row_id_stream = True

    def __init__(self, config):
        super().__init__(config)
        self._temp_for: tuple | None = None
        self._temp_allowed: bool | None = None

    def connect(self) -> None:
        c = self.config
        kwargs: dict[str, Any] = {
            "host": c.host, "port": c.port, "dbname": c.database or "postgres", "user": c.user,
            "password": c.password, "connect_timeout": c.connect_timeout,
            "application_name": "dbmasker", "keepalives": 1, "keepalives_idle": 30,
        }
        if c.tls == "require":
            kwargs["sslmode"] = "require"
        elif c.tls == "verify":
            kwargs["sslmode"] = "verify-full"
            if c.ca_file:
                kwargs["sslrootcert"] = c.ca_file
        self.conn = psycopg.connect(**{k: v for k, v in kwargs.items() if v not in ("", None)})
        self._temp_for = None

    def rollback(self) -> None:
        super().rollback()
        self._temp_for = None  # a rollback may also undo creation of the temporary table

    def set_lock_timeout(self, seconds: int) -> None:
        self.execute(f"SET lock_timeout = {int(seconds) * 1000}")
        self.commit()

    def quote(self, identifier: str) -> str:
        return '"' + identifier.replace('"', '""') + '"'

    def server_info(self) -> ServerInfo:
        row = self.query(
            "SELECT current_setting('server_version'), current_user, current_database(), "
            "r.rolsuper, has_schema_privilege(current_schema(), 'CREATE') "
            "FROM pg_roles r WHERE r.rolname = current_user"
        )[0]
        self.rollback()
        return ServerInfo(
            version=f"PostgreSQL {row[0]}", user=row[1], database=row[2], is_superuser=bool(row[3]),
            privilege_label="SUPERUSER" if row[3] else "normal role", can_create_table=bool(row[4]),
        )

    def default_schema(self) -> str:
        return self.query("SELECT current_schema()")[0][0]

    def table_exists(self, schema: str, table: str) -> bool:
        return bool(
            self.query(
                "SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {PH} AND c.relname = {PH}",
                (schema, table),
            )[0][0]
        )

    def _scope(self, schemas: Sequence[str] | None) -> tuple[str, list[Any]]:
        sql = (
            "c.relkind IN ('r','p') AND NOT c.relispartition "
            "AND n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema' "
            "AND has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT')"
        )
        if not schemas:
            return sql, []
        return sql + f" AND n.nspname = ANY({PH})", [list(schemas)]

    def list_tables(self, schemas: Sequence[str] | None = None) -> list[Table]:
        scope, params = self._scope(schemas)
        base = "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        columns = []
        for row in self.query(
            "SELECT n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod), "
            "COALESCE(bt.typname, t.typname), NOT a.attnotnull, "
            "information_schema._pg_char_max_length(a.atttypid, a.atttypmod), "
            "information_schema._pg_numeric_precision(a.atttypid, a.atttypmod), "
            "information_schema._pg_numeric_scale(a.atttypid, a.atttypmod), "
            "a.attgenerated <> '' OR a.attidentity = 'a' "
            f"{base} JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped "
            "JOIN pg_type t ON t.oid = a.atttypid LEFT JOIN pg_type bt ON bt.oid = NULLIF(t.typbasetype, 0) "
            f"WHERE {scope} ORDER BY n.nspname, c.relname, a.attnum",
            params,
        ):
            schema, table, name, data_type, type_name, nullable, length, precision, scale, generated = row
            columns.append((schema, table, Column(
                name=name, data_type=data_type, kind=_KINDS.get(type_name, "other"), nullable=nullable,
                max_length=length, precision=precision, scale=scale, generated=generated,
                int_max=_INT_MAX.get(type_name),
            )))
        keys = self.query(
            "SELECT n.nspname, c.relname, ic.relname, i.indisprimary, a.attname "
            f"{base} JOIN pg_index i ON i.indrelid = c.oid AND i.indisunique AND i.indisvalid "
            "AND i.indpred IS NULL AND i.indexprs IS NULL "
            "JOIN pg_class ic ON ic.oid = i.indexrelid "
            "CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY k(attnum, ord) "
            "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum "
            f"WHERE {scope} AND k.ord <= i.indnkeyatts ORDER BY 1, 2, 3, k.ord",
            params,
        )
        fks = self._foreign_key_rows()
        triggers = self.query(
            f"SELECT n.nspname, c.relname, tg.tgname {base} "
            "JOIN pg_trigger tg ON tg.tgrelid = c.oid AND NOT tg.tgisinternal AND tg.tgenabled <> 'D' "
            f"WHERE {scope}",
            params,
        )
        stats = self.query(
            "SELECT n.nspname, c.relname, CASE WHEN c.relkind = 'p' THEN "
            "(SELECT COALESCE(SUM(GREATEST(pc.reltuples, 0)), 0) FROM pg_partition_tree(c.oid) pt "
            "JOIN pg_class pc ON pc.oid = pt.relid WHERE pt.isleaf) ELSE GREATEST(c.reltuples, 0) END::bigint "
            f"{base} WHERE {scope}",
            params,
        )
        partitioned = set(
            self.query(f"SELECT n.nspname, c.relname {base} WHERE {scope} AND c.relkind = 'p'", params)
        )
        tables = build_tables(columns, keys, fks, triggers, stats)
        for table in tables:
            table.partitioned = (table.schema, table.name) in partitioned
        self.rollback()
        return tables

    def _foreign_key_rows(self) -> list[tuple]:
        return self.query(
            "SELECT n.nspname, c.relname, co.conname, a.attname, rn.nspname, rc.relname, ra.attname "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_constraint co ON co.conrelid = c.oid AND co.contype = 'f' AND co.conparentid = 0 "
            "CROSS JOIN LATERAL unnest(co.conkey, co.confkey) WITH ORDINALITY k(col, ref, ord) "
            "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.col "
            "JOIN pg_class rc ON rc.oid = co.confrelid JOIN pg_namespace rn ON rn.oid = rc.relnamespace "
            "JOIN pg_attribute ra ON ra.attrelid = rc.oid AND ra.attnum = k.ref "
            "WHERE n.nspname NOT LIKE 'pg\\_%' ORDER BY 1, 2, 3, k.ord"
        )

    def _stream_cursor(self) -> Any:
        return self.conn.cursor(name="dbmasker_column")

    def suspend_statement(self, fk: ForeignKeyRef) -> tuple[str, str]:
        # an empty search path makes the definition schema qualified, so it restores from any session
        self.execute("SET LOCAL search_path = pg_catalog")
        definition = self.query(
            "SELECT pg_get_constraintdef(co.oid) FROM pg_constraint co "
            "JOIN pg_class c ON c.oid = co.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {PH} AND c.relname = {PH} AND co.conname = {PH}",
            (fk.schema, fk.table, fk.name),
        )[0][0]
        self.rollback()
        target = f"ALTER TABLE {self.qualified(fk.schema, fk.table)}"
        name = self.quote(fk.name)
        return f"{target} DROP CONSTRAINT {name}", f"{target} ADD CONSTRAINT {name} {definition}"

    def constraint_active(self, fk: ForeignKeyRef) -> bool:
        return bool(self.query(
            "SELECT COUNT(*) FROM pg_constraint co JOIN pg_class c ON c.oid = co.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {PH} AND c.relname = {PH} AND co.conname = {PH}",
            (fk.schema, fk.table, fk.name),
        )[0][0])

    def _read_expr(self, table: Table, column: str) -> str:
        found = table.column(column)
        if found is not None and found.kind in ("json", "xml"):
            return f"{self.quote(column)}::text"
        return self.quote(column)

    def _prefix_expr(self, table: Table, column: str, chars: int) -> str:
        return f"LEFT({self.quote(column)}::text, {int(chars)})"

    def copy_checks(self) -> list:
        return [self._materialized_views, self._publications, self._statistics]

    def _materialized_views(self, schema, table, columns) -> list[str]:
        rows = self.query(
            "SELECT DISTINCT vn.nspname, v.relname FROM pg_depend d "
            "JOIN pg_rewrite r ON r.oid = d.objid "
            "JOIN pg_class v ON v.oid = r.ev_class AND v.relkind = 'm' "
            "JOIN pg_namespace vn ON vn.oid = v.relnamespace "
            "JOIN pg_class t ON t.oid = d.refobjid JOIN pg_namespace n ON n.oid = t.relnamespace "
            f"WHERE n.nspname = {PH} AND t.relname = {PH}",
            (schema, table),
        )
        return [f"materialized view {s}.{v} may keep old values: "
                f"REFRESH MATERIALIZED VIEW {self.qualified(s, v)} after masking" for s, v in rows]

    def _publications(self, schema, table, columns) -> list[str]:
        rows = self.query(
            f"SELECT pubname FROM pg_publication_tables WHERE schemaname = {PH} AND tablename = {PH}",
            (schema, table),
        )
        return [f"published by '{r[0]}': subscribers receive the changes and may already hold "
                "original values" for r in rows]

    def _statistics(self, schema, table, columns) -> list[str]:
        rows = self.query(
            f"SELECT attname FROM pg_stats WHERE schemaname = {PH} AND tablename = {PH} "
            f"AND attname = ANY({PH}) AND (most_common_vals IS NOT NULL OR histogram_bounds IS NOT NULL)",
            (schema, table, list(columns)),
        )
        if not rows:
            return []
        names = ", ".join(sorted(r[0] for r in rows))
        return [f"planner statistics hold sample values of {names}: "
                f"ANALYZE {self.qualified(schema, table)} after masking"]

    def sample_rows(self, table: Table, columns: Sequence[str], limit: int) -> list[tuple]:
        select_list = self._select_list(table, columns)
        source = self.qualified(table.schema, table.name)
        try:
            if table.row_estimate > 1_000_000 and not table.partitioned:
                percent = max(0.001, min(100.0, limit * 500.0 / table.row_estimate))
                rows = self.query(
                    f"SELECT {select_list} FROM {source} TABLESAMPLE SYSTEM ({percent:.6f}) LIMIT {int(limit)}"
                )
                if rows:
                    return rows
            return self.query(f"SELECT {select_list} FROM {source} LIMIT {int(limit)}")
        finally:
            self.rollback()

    def _after_clause(self, table, key_cols, last_key) -> tuple[str, list[Any]]:
        cols = ", ".join(self.quote(c) for c in key_cols)
        marks = ", ".join(PH for _ in key_cols)
        return f"({cols}) > ({marks})", list(last_key)

    def _upto_clause(self, table, key_cols, bound) -> tuple[str, list[Any]]:
        cols = ", ".join(self.quote(c) for c in key_cols)
        return f"({cols}) <= ({', '.join(PH for _ in key_cols)})", list(bound)

    def update_batch(self, table, key_cols, columns, rows) -> None:
        """COPY into a temporary table and update from it; row by row without the TEMP privilege."""
        if not rows:
            return
        if self._temp_allowed is None:
            self._temp_allowed = bool(
                self.query("SELECT has_database_privilege(current_database(), 'TEMP')")[0][0]
            )
        if not self._temp_allowed:
            super().update_batch(table, key_cols, columns, rows)
            return
        target = self.qualified(table.schema, table.name)
        names = ", ".join(self.quote(c) for c in [*key_cols, *columns])
        signature = (table.schema, table.name, tuple(key_cols), tuple(columns))
        if self._temp_for != signature:
            self.execute(f"DROP TABLE IF EXISTS {_TEMP}")
            self.execute(f"CREATE TEMPORARY TABLE dbmasker_batch ON COMMIT DELETE ROWS AS "
                         f"SELECT {names} FROM {target} LIMIT 0")
            self._temp_for = signature
        with self.conn.cursor() as cursor, cursor.copy(f"COPY {_TEMP} ({names}) FROM STDIN") as copy:
            for key, new in rows:
                copy.write_row((*key, *new))
        join = " AND ".join(f"t.{self.quote(c)} = v.{self.quote(c)}" for c in key_cols)
        sets = ", ".join(f"{self.quote(c)} = v.{self.quote(c)}" for c in columns)
        self.execute(f"UPDATE {target} AS t SET {sets} FROM {_TEMP} AS v WHERE {join}")

    def stream_row_ids(
        self, table: Table, columns: Sequence[str], size: int
    ) -> Iterator[list[tuple[tuple, tuple]]]:
        # A cursor keeps the snapshot taken at DECLARE, so rows we update are not revisited.
        select_list = self._select_list(table, columns)
        cursor = self.conn.cursor(name="dbmasker_stream")
        cursor.execute(
            f"SELECT tableoid::text, ctid::text, {select_list} "
            f"FROM {self.qualified(table.schema, table.name)}"
        )
        try:
            while True:
                rows = cursor.fetchmany(size)
                if not rows:
                    return
                yield [((r[0], r[1]), tuple(r[2:])) for r in rows]
        finally:
            if not self.conn.closed and self.conn.info.transaction_status != 3:  # not in error
                cursor.close()

    def update_by_row_id(
        self, table: Table, columns: Sequence[str], rows: Sequence[tuple[tuple, tuple]]
    ) -> None:
        sets = ", ".join(f"{self.quote(c)} = {PH}" for c in columns)
        sql = (
            f"UPDATE {self.qualified(table.schema, table.name)} SET {sets} "
            f"WHERE tableoid = {PH}::oid AND ctid = {PH}::tid"
        )
        self.execute_many(sql, [(*new, *rid) for rid, new in rows])

    def is_transient(self, exc: BaseException) -> bool:
        if not isinstance(exc, psycopg.Error):
            return False
        if self.conn is None or self.conn.closed or self.conn.broken:
            return True
        return (exc.sqlstate or "") in {"40001", "40P01", "55P03", "57P01", "08000", "08006"}

    def post_mask_advice(self) -> list[str]:
        return [
            "Old values stay in dead tuples: run VACUUM (FULL, ANALYZE) on masked tables "
            "(or pg_repack) before handing the database over.",
            "Old values also remain in WAL, replicas, logical slots and earlier backups: take a fresh "
            "dump of the masked copy and do not ship the original WAL archive.",
            "Check pg_stats, materialized views and audit tables, which may still hold original values.",
        ]
