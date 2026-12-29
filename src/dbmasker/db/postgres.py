"""PostgreSQL (14+) through psycopg 3."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

import psycopg

from dbmasker.db.base import PH, Adapter, build_tables
from dbmasker.db.checks import BLOCK, NOT_APPLICABLE, PASS, Capability, Identity
from dbmasker.models import Column, ForeignKeyRef, ServerInfo, SpecialIndex, Table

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
        if c.client_cert:
            kwargs.update(sslcert=c.client_cert, sslkey=c.client_key)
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

    def identity(self) -> Identity:
        # the system identifier is copied by physical clones, so the answering address counts too
        row = self.query(
            "SELECT (SELECT system_identifier::text FROM pg_control_system()), current_database(), "
            "(SELECT oid::text FROM pg_database WHERE datname = current_database()), "
            "COALESCE(host(inet_server_addr()), 'local socket'), COALESCE(inet_server_port()::text, "
            "current_setting('port')), pg_is_in_recovery(), current_setting('transaction_read_only'), "
            "current_setting('server_version')"
        )[0]
        self.rollback()
        return Identity(
            self.engine, {"system_identifier": row[0], "database": row[1], "database_oid": row[2]},
            {"address": row[3], "port": row[4]}, "replica" if row[5] else "primary", row[6] == "off",
            version=row[7],
        )

    _facts = (("character set", "SELECT current_setting('server_encoding')"),
              ("ssl", "SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid()"),
              ("open mode", "SELECT CASE WHEN pg_is_in_recovery() THEN 'recovery' ELSE 'read write' END"))

    def compatibility(self) -> tuple[bool, str]:
        major = self.conn.info.server_version // 10000
        return major < 14, f"psycopg {psycopg.__version__}, PostgreSQL {major}" + (
            ": older than the tested versions (14 and later)" if major < 14 else "")

    def update_rights(self, tables: Sequence[Table]) -> tuple[int | None, int]:
        rows = self.query(f"SELECT has_table_privilege(x::regclass, 'UPDATE') FROM unnest({PH}::text[]) x",
                          ([self.qualified(t.schema, t.name) for t in tables],))
        can = sum(bool(r[0]) for r in rows)
        return can, len(rows) - can

    def table_facts(self, schemas: Sequence[str] | None = None) -> dict:
        return {(s, t): (size, str(seen)[:16] if seen else "") for s, t, size, seen in self.query(
            "SELECT schemaname, relname, pg_total_relation_size(relid), GREATEST(last_analyze, last_autoanalyze) "
            "FROM pg_stat_user_tables")}

    def views(self, schemas: Sequence[str] | None = None) -> list[tuple[str, str, str]]:
        rows = self.query(
            "SELECT n.nspname, c.relname, CASE c.relkind WHEN 'v' THEN 'view' ELSE 'materialized view' END "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('v', 'm') "
            "AND n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema' ORDER BY 1, 2")
        return [r for r in rows if not schemas or r[0] in schemas]

    def _index_rows(self, table: Table) -> list[tuple]:
        return self.query(
            "SELECT i.relname, x.indisunique, a.attname FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid "
            "CROSS JOIN LATERAL unnest(x.indkey) WITH ORDINALITY k(n, pos) "
            "LEFT JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = k.n AND k.n > 0 "
            f"WHERE x.indrelid = {PH}::regclass ORDER BY 1, k.pos", (self.qualified(table.schema, table.name),))

    def denied_tables(self, schemas: Sequence[str] | None = None) -> list[tuple[str, str]]:
        where, params = "", []
        if schemas:
            where, params = f" AND n.nspname = ANY({PH})", [list(schemas)]
        rows = self.query(
            "SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind IN ('r','p') AND NOT c.relispartition AND n.nspname NOT LIKE 'pg\\_%' "
            "AND n.nspname <> 'information_schema' AND NOT (has_schema_privilege(n.oid, 'USAGE') "
            f"AND has_table_privilege(c.oid, 'SELECT')){where} ORDER BY 1, 2", params)
        self.rollback()
        return rows

    def visibility_checks(self) -> list:
        return [self._check_row_visibility]

    def write_checks(self) -> list:
        return [self._check_triggers, self._check_partition_key, self._check_inheritance,
                self._check_publications, self._check_materialized_views]

    def database_checks(self) -> list:
        return [self._check_replication]

    def _check_row_visibility(self, table: Table) -> Capability:
        name = self.qualified(table.schema, table.name)
        secured = self.query(f"SELECT relrowsecurity FROM pg_class WHERE oid = {PH}::regclass", (name,))[0][0]
        if not secured:
            return Capability("row_visibility", PASS, "no row level security")
        self.execute("SET LOCAL row_security = off")  # makes a filtered read an error instead of a subset
        try:
            self.query(f"SELECT 1 FROM {name} LIMIT 1")
        except psycopg.errors.InsufficientPrivilege:
            return Capability("row_visibility", BLOCK, "row level security hides rows from this account")
        return Capability("row_visibility", PASS, "row level security does not filter this account")

    def _check_triggers(self, table: Table, columns: Sequence[str]) -> Capability:
        rows = self.query(  # including triggers of single partitions
            "SELECT tg.tgname FROM pg_trigger tg WHERE NOT tg.tgisinternal AND tg.tgenabled <> 'D' "
            f"AND tg.tgrelid IN (SELECT {PH}::regclass::oid UNION SELECT relid FROM pg_partition_tree({PH}::regclass))",
            [self.qualified(table.schema, table.name)] * 2)
        return self._found("triggers", [r[0] for r in rows],
                           "triggers may copy original values elsewhere, disable them on the copy",
                           "no enabled trigger")

    def _check_inheritance(self, table: Table, columns: Sequence[str]) -> Capability:
        if table.partitioned:
            return Capability("inheritance", NOT_APPLICABLE, "declarative partitioning")
        rows = self.query(f"SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = {PH}::regclass",
                          (self.qualified(table.schema, table.name),))
        return self._found("inheritance", [r[0] for r in rows],
                           "keys are not unique across child tables, mask them one by one", "no child tables")

    def _check_publications(self, table: Table, columns: Sequence[str]) -> Capability:
        rows = self.query(
            "SELECT DISTINCT p.pubname FROM pg_publication_tables p "
            "JOIN pg_namespace n ON n.nspname = p.schemaname "
            "JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = p.tablename "
            f"WHERE c.oid IN (SELECT {PH}::regclass::oid UNION SELECT relid FROM pg_partition_tree({PH}::regclass))",
            [self.qualified(table.schema, table.name)] * 2)
        return self._found("publications", [r[0] for r in rows], "changes are sent to subscribers",
                           "not published")

    def _check_materialized_views(self, table: Table, columns: Sequence[str]) -> Capability:
        return self._found("materialized_views", self._materialized_views(table.schema, table.name, columns),
                           "copies keep original values", "no materialized view reads this table")

    def _check_replication(self) -> Capability:
        slots, senders, subscriptions = self.query(
            "SELECT (SELECT COUNT(*) FROM pg_replication_slots), (SELECT COUNT(*) FROM pg_stat_replication), "
            "(SELECT COUNT(*) FROM pg_subscription s JOIN pg_database d ON d.oid = s.subdbid "
            "WHERE d.datname = current_database())")[0]
        names = [f"{count} {what}" for count, what in (
            (slots, "replication slot(s)"), (senders, "connected standby or subscriber(s)"),
            (subscriptions, "subscription(s)")) if count]
        return self._found("replication", names, "this server is part of a replication setup", "no replication")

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
            "a.attgenerated <> '' OR a.attidentity = 'a', col_description(c.oid, a.attnum) "
            f"{base} JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped "
            "JOIN pg_type t ON t.oid = a.atttypid LEFT JOIN pg_type bt ON bt.oid = NULLIF(t.typbasetype, 0) "
            f"WHERE {scope} ORDER BY n.nspname, c.relname, a.attnum",
            params,
        ):
            schema, table, name, data_type, type_name, nullable, length, precision, scale, generated, comment = row
            columns.append((schema, table, Column(
                name=name, data_type=data_type, kind=_KINDS.get(type_name, "other"), nullable=nullable,
                max_length=length, precision=precision, scale=scale, generated=generated,
                int_max=_INT_MAX.get(type_name), collation="citext_ci_as" if type_name == "citext" else "",
                comment=comment or "",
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
        part_keys: dict[tuple[str, str], list[str]] = {}
        for schema, name, column in self.query(
            f"SELECT n.nspname, c.relname, a.attname {base} JOIN pg_partitioned_table pt ON pt.partrelid = c.oid "
            f"JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(pt.partattrs::int2[]) WHERE {scope}",
            params,
        ):
            part_keys.setdefault((schema, name), []).append(column)
        special = self.query(
            "SELECT n.nspname, c.relname, ic.relname, CASE WHEN i.indisexclusion THEN 'exclusion constraint' "
            "WHEN i.indpred IS NOT NULL THEN 'filtered index' ELSE 'expression index' END, "
            "ARRAY(SELECT DISTINCT a.attname::text FROM pg_depend d JOIN pg_attribute a ON a.attrelid = c.oid "
            "AND a.attnum = d.refobjsubid WHERE d.objid = i.indexrelid AND d.refobjid = c.oid AND d.refobjsubid > 0) "
            f"{base} JOIN pg_index i ON i.indrelid = c.oid JOIN pg_class ic ON ic.oid = i.indexrelid "
            "WHERE (i.indisexclusion OR (i.indisunique AND (i.indpred IS NOT NULL OR i.indexprs IS NOT NULL))) "
            f"AND {scope}",
            params,
        )
        not_distinct: set = set()
        if self.conn.info.server_version >= 150000:
            not_distinct = set(self.query(
                f"SELECT n.nspname, c.relname, ic.relname {base} JOIN pg_index i ON i.indrelid = c.oid "
                f"JOIN pg_class ic ON ic.oid = i.indexrelid WHERE i.indnullsnotdistinct AND {scope}", params))
        tables = build_tables(columns, keys, fks, triggers, stats)
        by_name = {(t.schema, t.name): t for t in tables}
        for schema, name, index, reason, used in special:
            if (schema, name) in by_name:
                by_name[(schema, name)].special_indexes.append(SpecialIndex(index, reason, list(used)))
        for table in tables:
            table.partitioned = (table.schema, table.name) in partitioned
            table.partition_columns = part_keys.get((table.schema, table.name), [])
            for key in table.unique_keys:
                key.nulls_equal = (table.schema, table.name, key.name) in not_distinct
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

    def constraint_state(self, fk: ForeignKeyRef) -> list[str]:
        return [str(self.query(
            "SELECT co.convalidated FROM pg_constraint co JOIN pg_class c ON c.oid = co.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {PH} AND c.relname = {PH} AND co.conname = {PH}",
            (fk.schema, fk.table, fk.name))[0][0])]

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

    def partitions(self, table: Table) -> list[str]:
        return [self.qualified(s, n) for s, n in self.query(
            "SELECT n.nspname, c.relname FROM pg_partition_tree(\x00::regclass) p JOIN pg_class c ON c.oid = p.relid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE p.isleaf AND p.relid <> p.parentrelid "
            "AND p.level > 0 ORDER BY pg_get_expr(c.relpartbound, c.oid), c.relname",
            (self.qualified(table.schema, table.name),))]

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
