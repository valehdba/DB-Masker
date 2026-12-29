"""SQL Server 2017+ through pymssql (FreeTDS is bundled, no ODBC driver needed)."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import Any

import pymssql

from dbmasker.db.base import PH, TEMP_KEY_COLUMN, Adapter, build_tables
from dbmasker.models import Column, ForeignKeyRef, ServerInfo, Table

_KINDS = {
    "char": "string", "varchar": "string", "nchar": "string", "nvarchar": "string",
    "text": "string", "ntext": "string",
    "tinyint": "int", "smallint": "int", "int": "int", "bigint": "int",
    "decimal": "decimal", "numeric": "decimal", "float": "float", "real": "float",
    "date": "date", "datetime": "datetime", "datetime2": "datetime", "smalldatetime": "datetime",
    "uniqueidentifier": "uuid", "binary": "binary", "varbinary": "binary", "bit": "bool", "xml": "xml",
    "timestamp": "other",
}
_INT_MAX = {"tinyint": 255, "smallint": 2**15 - 1, "int": 2**31 - 1, "bigint": 2**63 - 1}
_TEMP = "#dbmasker_batch"


class MSSQLAdapter(Adapter):
    engine = "mssql"
    supports_temp_key = True
    # datetime/binary literals do not round-trip exactly through FreeTDS substitution
    key_kinds = ("int", "decimal", "string", "uuid", "date")

    def __init__(self, config):
        super().__init__(config)
        self._temp_for: tuple | None = None

    def connect(self) -> None:
        c = self.config
        kwargs: dict[str, Any] = {
            "server": c.host, "port": str(c.port), "database": c.database or "master",
            "login_timeout": c.connect_timeout, "charset": "UTF-8", "autocommit": False,
            "appname": "dbmasker", "tds_version": "7.4",
        }
        if c.windows_auth:
            if sys.platform != "win32":
                raise ValueError("Windows authentication is only available on Windows.")
        else:
            kwargs.update(user=c.user, password=c.password)
        if c.tls in ("require", "verify"):
            kwargs["encryption"] = "require"
        self.conn = pymssql.connect(**kwargs)
        self._temp_for = None

    def set_lock_timeout(self, seconds: int) -> None:
        self.execute(f"SET LOCK_TIMEOUT {int(seconds) * 1000}")
        self.commit()

    def quote(self, identifier: str) -> str:
        return "[" + identifier.replace("]", "]]") + "]"

    def server_info(self) -> ServerInfo:
        row = self.query(
            "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)), SUSER_SNAME(), DB_NAME(), "
            "IS_SRVROLEMEMBER('sysadmin'), IS_MEMBER('db_owner'), "
            "HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'CREATE TABLE')"
        )[0]
        self.rollback()
        is_super = row[3] == 1
        label = "sysadmin" if is_super else ("db_owner" if row[4] == 1 else "normal user")
        notes = []
        if self.config.tls == "verify":
            notes.append("Certificate verification is not supported by this driver; encryption is required only.")
        return ServerInfo(
            version=f"SQL Server {row[0]}", user=row[1], database=row[2], is_superuser=is_super,
            privilege_label=label, can_create_table=row[5] == 1, notes=notes,
        )

    def default_schema(self) -> str:
        return self.query("SELECT SCHEMA_NAME()")[0][0]

    def table_exists(self, schema: str, table: str) -> bool:
        return bool(
            self.query(
                "SELECT COUNT(*) FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id "
                f"WHERE s.name = {PH} AND t.name = {PH}",
                (schema, table),
            )[0][0]
        )

    def has_column(self, schema: str, table: str, column: str) -> bool:
        return bool(
            self.query(
                "SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id "
                "JOIN sys.schemas s ON s.schema_id = t.schema_id "
                f"WHERE s.name = {PH} AND t.name = {PH} AND c.name = {PH}",
                (schema, table, column),
            )[0][0]
        )

    def _checkpoint_ddl(self, name: str) -> str:
        return (
            f"CREATE TABLE {name} (job_id nvarchar(40) NOT NULL, table_name nvarchar(300) NOT NULL, "
            "state nvarchar(max), PRIMARY KEY (job_id, table_name))"
        )

    def list_tables(self, schemas: Sequence[str] | None = None) -> list[Table]:
        scope = "t.is_ms_shipped = 0 AND t.temporal_type <> 1"  # skip history tables
        params: list[Any] = []
        if schemas:
            scope += f" AND s.name IN ({', '.join(PH for _ in schemas)})"
            params = list(schemas)
        base = "FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id "
        columns = []
        for row in self.query(
            "SELECT s.name, t.name, c.name, COALESCE(ty.name, TYPE_NAME(c.user_type_id)), c.is_nullable, c.max_length, c.precision, c.scale, "
            "c.is_computed, c.is_identity, c.generated_always_type "
            f"{base} JOIN sys.columns c ON c.object_id = t.object_id "
            # geography, geometry and hierarchyid have no base type: they must still be listed
            "LEFT JOIN sys.types ty ON ty.user_type_id = c.system_type_id "
            f"WHERE {scope} ORDER BY s.name, t.name, c.column_id",
            params,
        ):
            schema, table, name, type_name, nullable, length, precision, scale = row[:8]
            computed, identity, generated_always = row[8:]
            unicode_type = type_name in ("nchar", "nvarchar", "ntext")
            max_length = None
            if _KINDS.get(type_name) == "string" and length != -1 and type_name not in ("text", "ntext"):
                max_length = length // 2 if unicode_type else length
            text = type_name
            if _KINDS.get(type_name) == "string" and type_name not in ("text", "ntext"):
                text = f"{type_name}({max_length if max_length is not None else 'max'})"
            columns.append((schema, table, Column(
                name=name, data_type=text, kind=_KINDS.get(type_name, "other"), nullable=bool(nullable),
                max_length=max_length, byte_length=not unicode_type and max_length is not None,
                precision=precision, scale=scale,
                generated=bool(computed or identity or generated_always),
                int_max=_INT_MAX.get(type_name),
            )))
        keys = self.query(
            "SELECT s.name, t.name, i.name, i.is_primary_key, c.name "
            f"{base} JOIN sys.indexes i ON i.object_id = t.object_id AND i.is_unique = 1 "
            "AND i.has_filter = 0 AND i.is_disabled = 0 "
            "JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id "
            "AND ic.is_included_column = 0 "
            "JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id "
            f"WHERE {scope} ORDER BY s.name, t.name, i.name, ic.key_ordinal",
            params,
        )
        fks = self._foreign_key_rows()
        triggers = self.query(
            f"SELECT s.name, t.name, tr.name {base} JOIN sys.triggers tr ON tr.parent_id = t.object_id "
            f"AND tr.is_disabled = 0 WHERE {scope}",
            params,
        )
        stats = self.query(
            f"SELECT s.name, t.name, SUM(p.rows) {base} JOIN sys.partitions p ON p.object_id = t.object_id "
            f"AND p.index_id IN (0, 1) WHERE {scope} GROUP BY s.name, t.name",
            params,
        )
        temporal = set(self.query(f"SELECT s.name, t.name {base} WHERE t.temporal_type = 2"))
        tables = build_tables(columns, keys, fks, triggers, stats)
        for table in tables:
            table.temporal = (table.schema, table.name) in temporal
        self.rollback()
        return tables

    def _foreign_key_rows(self) -> list[tuple]:
        return self.query(
            "SELECT s.name, t.name, f.name, c.name, rs.name, rt.name, rc.name FROM sys.foreign_keys f "
            "JOIN sys.foreign_key_columns fc ON fc.constraint_object_id = f.object_id "
            "JOIN sys.tables t ON t.object_id = f.parent_object_id "
            "JOIN sys.schemas s ON s.schema_id = t.schema_id "
            "JOIN sys.columns c ON c.object_id = t.object_id AND c.column_id = fc.parent_column_id "
            "JOIN sys.tables rt ON rt.object_id = f.referenced_object_id "
            "JOIN sys.schemas rs ON rs.schema_id = rt.schema_id "
            "JOIN sys.columns rc ON rc.object_id = rt.object_id AND rc.column_id = fc.referenced_column_id "
            "WHERE f.is_disabled = 0 ORDER BY 1, 2, 3, fc.constraint_column_id"
        )

    def _foreign_key_flags(self, fk: ForeignKeyRef) -> tuple:
        return self.query(
            "SELECT f.is_disabled, f.is_not_trusted FROM sys.foreign_keys f "
            "JOIN sys.tables t ON t.object_id = f.parent_object_id "
            "JOIN sys.schemas s ON s.schema_id = t.schema_id "
            f"WHERE s.name = {PH} AND t.name = {PH} AND f.name = {PH}",
            (fk.schema, fk.table, fk.name),
        )[0]

    def suspend_statement(self, fk: ForeignKeyRef) -> tuple[str, str]:
        target = f"ALTER TABLE {self.qualified(fk.schema, fk.table)}"
        name = self.quote(fk.name)
        check = "" if self._foreign_key_flags(fk)[1] else "WITH CHECK "  # keep the trust state
        return f"{target} NOCHECK CONSTRAINT {name}", f"{target} {check}CHECK CONSTRAINT {name}"

    def constraint_active(self, fk: ForeignKeyRef) -> bool:
        return not self._foreign_key_flags(fk)[0]

    def _read_expr(self, table: Table, column: str) -> str:
        found = table.column(column)
        if found is not None and found.kind == "xml":
            return f"CAST({self.quote(column)} AS nvarchar(max)) AS {self.quote(column)}"
        return self.quote(column)

    def _prefix_expr(self, table: Table, column: str, chars: int) -> str:
        return f"LEFT(CAST({self.quote(column)} AS nvarchar(max)), {int(chars)})"

    def _first_rows_sql(self, select_list: str, source: str, limit: int) -> str:
        return f"SELECT TOP ({int(limit)}) {select_list} FROM {source}"

    def copy_checks(self) -> list:
        return [self._tracking, self._statistics]

    def _tracking(self, schema, table, columns) -> list[str]:
        row = self.query(
            "SELECT t.is_tracked_by_cdc, t.is_replicated, "
            "(SELECT COUNT(*) FROM sys.change_tracking_tables c WHERE c.object_id = t.object_id) "
            "FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id "
            f"WHERE s.name = {PH} AND t.name = {PH}",
            (schema, table),
        )[0]
        found = []
        if row[0]:
            found.append("Change Data Capture is on: its change table keeps original values "
                         "(sys.sp_cdc_disable_table on the copy)")
        if row[1]:
            found.append("the table is replicated: subscribers hold original values")
        if row[2]:
            found.append("Change Tracking is on: disable it on the copy "
                         f"(ALTER TABLE {self.qualified(schema, table)} DISABLE CHANGE_TRACKING)")
        return found

    def _statistics(self, schema, table, columns) -> list[str]:
        rows = self.query(
            "SELECT DISTINCT c.name FROM sys.stats st "
            "JOIN sys.stats_columns sc ON sc.object_id = st.object_id AND sc.stats_id = st.stats_id "
            "AND sc.stats_column_id = 1 "
            "JOIN sys.columns c ON c.object_id = sc.object_id AND c.column_id = sc.column_id "
            "JOIN sys.tables t ON t.object_id = st.object_id "
            "JOIN sys.schemas s ON s.schema_id = t.schema_id "
            "CROSS APPLY sys.dm_db_stats_properties(st.object_id, st.stats_id) p "
            f"WHERE s.name = {PH} AND t.name = {PH} AND p.rows > 0",
            (schema, table),
        )
        names = sorted({r[0] for r in rows} & set(columns))
        if not names:
            return []
        return [f"statistics histograms hold values of {', '.join(names)}: "
                f"UPDATE STATISTICS {self.qualified(schema, table)} WITH FULLSCAN after masking"]

    def sample_rows(self, table: Table, columns: Sequence[str], limit: int) -> list[tuple]:
        select_list = self._select_list(table, columns)
        try:
            return self.query(
                f"SELECT TOP ({int(limit)}) {select_list} FROM {self.qualified(table.schema, table.name)}"
            )
        finally:
            self.rollback()

    def _key_mark(self, table: Table, column: str) -> str:
        # Parameters arrive as nvarchar. Compared with a varchar key they would follow other
        # ordering rules than ORDER BY does, and keyset paging would skip rows.
        col = table.column(column)
        if col is not None and col.data_type.split("(")[0] in ("char", "varchar"):
            return f"CAST({PH} AS varchar(8000))"
        return PH

    def _limit_sql(self, select_list, source, where, order, limit) -> str:
        where_sql = f" WHERE {where}" if where else ""
        return f"SELECT TOP ({int(limit)}) {select_list} FROM {source}{where_sql} ORDER BY {order}"

    def _key_offset_sql(self, select_list, source, where, order, skip) -> str:
        where_sql = f" WHERE {where}" if where else ""
        return (f"SELECT {select_list} FROM {source}{where_sql} ORDER BY {order} "
                f"OFFSET {int(skip)} ROWS FETCH NEXT 1 ROWS ONLY")

    def update_batch(self, table, key_cols, columns, rows) -> None:
        """Set-based update through a #temp table (pymssql executemany is one round trip per row)."""
        if not rows:
            return
        target = self.qualified(table.schema, table.name)
        names = [self.quote(c) for c in [*key_cols, *columns]]
        signature = (table.schema, table.name, tuple(key_cols), tuple(columns))
        if self._temp_for != signature:
            self.execute(f"IF OBJECT_ID('tempdb..{_TEMP}') IS NOT NULL DROP TABLE {_TEMP}")
            # UNION ALL strips the IDENTITY property while keeping types and collations
            select = f"SELECT TOP (0) {', '.join(names)} FROM {target}"
            self.execute(f"SELECT * INTO {_TEMP} FROM ({select} UNION ALL {select}) AS s")
            self._temp_for = signature
        else:
            self.execute(f"TRUNCATE TABLE {_TEMP}")
        row_marks = "(" + ", ".join(PH for _ in names) + ")"
        for start in range(0, len(rows), 1000):  # VALUES limit
            chunk = rows[start : start + 1000]
            params: list[Any] = []
            for key, new in chunk:
                params.extend(key)
                params.extend(new)
            self.execute(
                f"INSERT INTO {_TEMP} ({', '.join(names)}) VALUES {', '.join([row_marks] * len(chunk))}",
                params,
            )
        join = " AND ".join(f"t.{self.quote(c)} = v.{self.quote(c)}" for c in key_cols)
        sets = ", ".join(f"t.{self.quote(c)} = v.{self.quote(c)}" for c in columns)
        # the hint also fixes the join order: scanning the target would lock rows of other workers
        self.execute(f"UPDATE t SET {sets} FROM {_TEMP} AS v INNER LOOP JOIN {target} AS t ON {join}")

    def rollback(self) -> None:
        super().rollback()
        self._temp_for = None  # a rollback also undoes creation of the #temp table

    def add_temp_key(self, table: Table) -> None:
        name = self.quote(TEMP_KEY_COLUMN)
        target = self.qualified(table.schema, table.name)
        self.execute(f"ALTER TABLE {target} ADD {name} bigint IDENTITY(1,1) NOT NULL")
        self.execute(f"CREATE UNIQUE INDEX {self.quote('ix_' + TEMP_KEY_COLUMN)} ON {target} ({name})")
        self.commit()

    def drop_temp_key(self, table: Table) -> None:
        target = self.qualified(table.schema, table.name)
        self.execute(f"DROP INDEX {self.quote('ix_' + TEMP_KEY_COLUMN)} ON {target}")
        self.execute(f"ALTER TABLE {target} DROP COLUMN {self.quote(TEMP_KEY_COLUMN)}")
        self.commit()

    def is_transient(self, exc: BaseException) -> bool:
        if not isinstance(exc, pymssql.Error):
            return False
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else None
        if code in (596, 1205, 1222, 6005, 20002, 20003, 20004, 20006, 20009, 20017, 20047):
            return True
        return isinstance(exc, pymssql.InterfaceError)

    def post_mask_advice(self) -> list[str]:
        return [
            "The transaction log and existing backups still contain original values: back up the masked "
            "database fresh, then shrink/rebuild the log before distributing it.",
            "Check temporal history tables, Change Data Capture and Change Tracking tables.",
            "Rebuild indexes (ALTER INDEX ALL ... REBUILD) to drop ghost records.",
        ]
