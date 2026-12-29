"""SQL Server 2017+ through pymssql (FreeTDS is bundled, no ODBC driver needed)."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import Any

import pymssql

from dbmasker.db.base import PH, TEMP_KEY_COLUMN, Adapter, build_tables
from dbmasker.db.checks import PASS, UNKNOWN, Capability, Identity
from dbmasker.errors import SafeError, error_code
from dbmasker.models import Column, ForeignKeyRef, ServerInfo, SpecialIndex, Table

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


_TRANSIENT = {"596", "1205", "1222", "6005", "20002", "20003", "20004", "20006", "20009", "20017", "20047"}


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
        if c.tls == "verify":
            raise SafeError("the SQL Server driver cannot verify server certificates. Choose 'require' "
                            "(encryption without verification) if you accept that, on a trusted network")
        kwargs: dict[str, Any] = {
            "server": c.host, "port": str(c.port), "database": c.database or "master",
            "login_timeout": c.connect_timeout, "charset": "UTF-8", "autocommit": False,
            "appname": "dbmasker", "tds_version": "7.4",
        }
        if c.windows_auth:
            if sys.platform != "win32":
                raise SafeError("Windows authentication is only available on Windows.")
        else:
            kwargs.update(user=c.user, password=c.password)
        if c.tls == "require":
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
        notes = ["Encrypted, but the server certificate is not verified."] if self.config.tls == "require" else []
        return ServerInfo(
            version=f"SQL Server {row[0]}", user=row[1], database=row[2], is_superuser=is_super,
            privilege_label=label, can_create_table=row[5] == 1, notes=notes,
        )

    _facts = (("character set", "SELECT CAST(DATABASEPROPERTYEX(DB_NAME(), 'Collation') AS nvarchar(128))"),
              ("edition", "SELECT CAST(SERVERPROPERTY('Edition') AS nvarchar(128))"),
              ("instance", "SELECT CAST(COALESCE(SERVERPROPERTY('InstanceName'), 'default') AS nvarchar(128))"),
              ("open mode", "SELECT CAST(DATABASEPROPERTYEX(DB_NAME(), 'Updateability') AS nvarchar(60))"))

    def compatibility(self) -> tuple[bool, str]:
        major = int(self.query("SELECT CAST(SERVERPROPERTY('ProductMajorVersion') AS int)")[0][0] or 0)
        return major < 14, f"pymssql {pymssql.__version__}, server version {major}" + (
            ": older than the tested versions (2017 and later)" if major < 14 else "")

    def update_rights(self, tables: Sequence[Table]) -> tuple[int | None, int]:
        can = sum(self.query(f"SELECT HAS_PERMS_BY_NAME({PH}, 'OBJECT', 'UPDATE') AS p",
                             (self.qualified(t.schema, t.name),))[0][0] == 1 for t in tables)
        return can, len(tables) - can

    def table_facts(self, schemas: Sequence[str] | None = None) -> dict:
        return {(s, t): (int(size) if size is not None else None, str(seen)[:16] if seen else "")
                for s, t, size, seen in self.query(
            "SELECT s.name, t.name, (SELECT SUM(a.total_pages) * 8192 FROM sys.partitions p "
            "JOIN sys.allocation_units a ON a.container_id = p.partition_id WHERE p.object_id = t.object_id) AS size, "
            "(SELECT MAX(STATS_DATE(i.object_id, i.stats_id)) FROM sys.stats i WHERE i.object_id = t.object_id) AS seen "
            "FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id")}

    def views(self, schemas: Sequence[str] | None = None) -> list[tuple[str, str, str]]:
        rows = self.query("SELECT s.name, v.name, 'view' AS kind FROM sys.views v JOIN sys.schemas s "
                          "ON s.schema_id = v.schema_id WHERE v.is_ms_shipped = 0 ORDER BY s.name, v.name")
        return [r for r in rows if not schemas or r[0] in schemas]

    def _index_rows(self, table: Table) -> list[tuple]:
        return self.query(
            "SELECT i.name AS index_name, i.is_unique, c.name AS column_name FROM sys.indexes i JOIN sys.index_columns k "
            "ON k.object_id = i.object_id AND k.index_id = i.index_id JOIN sys.columns c ON c.object_id = k.object_id "
            f"AND c.column_id = k.column_id WHERE i.object_id = OBJECT_ID({PH}) AND i.name IS NOT NULL "
            "ORDER BY i.name, k.key_ordinal", (self.qualified(table.schema, table.name),))

    def identity(self) -> Identity:
        row = self.query(
            "SELECT CAST(@@SERVERNAME AS nvarchar(256)), CAST(SERVERPROPERTY('MachineName') AS nvarchar(256)), "
            "DB_NAME(), CONVERT(varchar(30), d.create_date, 126), "
            "CAST(DATABASEPROPERTYEX(DB_NAME(), 'Updateability') AS nvarchar(60)), d.is_read_only, d.state_desc, "
            "CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)), CAST(SERVERPROPERTY('IsHadrEnabled') AS int) "
            "FROM sys.databases d WHERE d.database_id = DB_ID()"
        )[0]
        unknown = []
        guid = self.query("SELECT CAST(database_guid AS varchar(40)) FROM sys.database_recovery_status "
                          "WHERE database_id = DB_ID()")
        if not guid or not guid[0][0]:
            unknown.append("database GUID (sys.database_recovery_status)")
        role = "primary"
        if row[8] == 1:
            try:
                if self.query("SELECT sys.fn_hadr_is_primary_replica(DB_NAME())")[0][0] is False:
                    role = "replica"
            except pymssql.Error as exc:
                self._raise_if_lost(exc)
                role = "unknown"
                unknown.append("availability group role (VIEW SERVER STATE)")
        self.rollback()
        return Identity(
            self.engine,
            {"database": row[2], "database_guid": str(guid[0][0]) if guid else "", "created": row[3]},
            {"server": str(row[0]), "machine": str(row[1])}, role,
            row[4] == "READ_WRITE" and not row[5] and row[6] == "ONLINE", unknown, row[7],
        )

    def visibility_checks(self) -> list:
        return [self._check_row_visibility, self._check_read_masking, self._check_encryption]

    def write_checks(self) -> list:
        return [self._check_triggers, self._check_temporal, self._check_cdc, self._check_replication]

    _TABLE = ("FROM sys.tables t JOIN sys.schemas s ON s.schema_id = t.schema_id "
              f"WHERE s.name = {PH} AND t.name = {PH}")

    def _definitions_visible(self) -> bool:
        """Without this right the catalog leaves out policies and masks instead of raising an error."""
        return self.query("SELECT HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION')")[0][0] == 1

    def _hidden(self, check: str) -> Capability:
        return Capability(check, UNKNOWN, "needs VIEW DEFINITION on the database to be checked",
                          acknowledgeable=check not in self.mandatory_checks)

    def _check_row_visibility(self, table: Table) -> Capability:
        if not self._definitions_visible():
            return self._hidden("row_visibility")
        rows = self.query(
            "SELECT p.name FROM sys.security_policies p JOIN sys.security_predicates x "
            "ON x.object_id = p.object_id JOIN sys.tables t ON t.object_id = x.target_object_id "
            "JOIN sys.schemas s ON s.schema_id = t.schema_id "
            f"WHERE p.is_enabled = 1 AND s.name = {PH} AND t.name = {PH}", (table.schema, table.name))
        return self._found("row_visibility", [r[0] for r in rows],
                           "a security policy filters rows, turn it off on the copy", "no security policy")

    def _check_read_masking(self, table: Table) -> Capability:
        if not self._definitions_visible():
            return self._hidden("read_masking")
        rows = self.query(
            "SELECT m.name FROM sys.masked_columns m JOIN sys.tables t ON t.object_id = m.object_id "
            f"JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE m.is_masked = 1 AND s.name = {PH} "
            f"AND t.name = {PH}", (table.schema, table.name))
        if rows and self.query("SELECT HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'UNMASK')")[0][0] == 1:
            return Capability("read_masking", PASS, "dynamic data masking, but this account has UNMASK")
        return self._found("read_masking", [r[0] for r in rows],
                           "dynamic data masking hides the real values from this account (grant UNMASK)",
                           "no dynamic data masking")

    def _check_encryption(self, table: Table) -> Capability:
        rows = self.query("SELECT c.name FROM sys.columns c WHERE c.encryption_type IS NOT NULL AND c.object_id = "
                          f"(SELECT t.object_id {self._TABLE})", (table.schema, table.name))
        return self._found("encryption", [r[0] for r in rows],
                           "Always Encrypted columns cannot be read or masked here", "no Always Encrypted column")

    def _check_triggers(self, table: Table, columns: Sequence[str]) -> Capability:
        if not table.triggers and not self._definitions_visible():
            return self._hidden("triggers")
        return super()._check_triggers(table, columns)

    def _check_temporal(self, table: Table, columns: Sequence[str]) -> Capability:
        return self._found("temporal", ["system versioning"] if table.temporal else [],
                           "the history table keeps every original value, turn versioning off and empty it",
                           "not a temporal table")

    def _check_cdc(self, table: Table, columns: Sequence[str]) -> Capability:
        row = self.query(f"SELECT t.is_tracked_by_cdc {self._TABLE}", (table.schema, table.name))[0]
        return self._found("cdc", ["Change Data Capture"] if row[0] else [],
                           "change tables keep original values", "no change data capture")

    def _check_replication(self, table: Table, columns: Sequence[str]) -> Capability:
        row = self.query(
            "SELECT t.is_replicated, t.is_published, t.is_schema_published, t.is_merge_published "
            f"{self._TABLE}", (table.schema, table.name))[0]
        return self._found("replication", ["publication"] if any(row) else [],
                           "changes are sent to subscribers", "not replicated")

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
            "c.is_computed, c.is_identity, c.generated_always_type, c.collation_name, "
            "CAST(ep.value AS nvarchar(400)) "
            f"{base} JOIN sys.columns c ON c.object_id = t.object_id "
            # geography, geometry and hierarchyid have no base type: they must still be listed
            "LEFT JOIN sys.types ty ON ty.user_type_id = c.system_type_id "
            "LEFT JOIN sys.extended_properties ep ON ep.class = 1 AND ep.major_id = c.object_id "
            "AND ep.minor_id = c.column_id AND ep.name = 'MS_Description' "
            f"WHERE {scope} ORDER BY s.name, t.name, c.column_id",
            params,
        ):
            schema, table, name, type_name, nullable, length, precision, scale = row[:8]
            computed, identity, generated_always, collation, comment = row[8:]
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
                collation=collation if collation and "_BIN" not in collation.upper() else "",
                comment=comment or "",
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
        special = self.query(
            f"SELECT s.name, t.name, i.name, c.name {base} JOIN sys.indexes i ON i.object_id = t.object_id "
            "AND i.is_unique = 1 AND i.has_filter = 1 AND i.is_disabled = 0 "
            "JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id "
            "JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id "
            f"WHERE {scope}", params)
        partitioned = self.query(
            f"SELECT s.name, t.name, c.name {base} JOIN sys.indexes i ON i.object_id = t.object_id "
            "AND i.index_id IN (0, 1) JOIN sys.partition_schemes ps ON ps.data_space_id = i.data_space_id "
            "JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id "
            "AND ic.partition_ordinal = 1 JOIN sys.columns c ON c.object_id = ic.object_id "
            f"AND c.column_id = ic.column_id WHERE {scope}", params)
        tables = build_tables(columns, keys, fks, triggers, stats)
        by_name = {(t.schema, t.name): t for t in tables}
        filtered: dict[tuple[str, str, str], SpecialIndex] = {}
        for schema, name, index, column in special:
            if (schema, name, index) not in filtered:
                filtered[(schema, name, index)] = SpecialIndex(index, "filtered index")
                by_name[(schema, name)].special_indexes.append(filtered[(schema, name, index)])
            filtered[(schema, name, index)].columns.append(column)
        for schema, name, column in partitioned:
            by_name[(schema, name)].partitioned = True
            by_name[(schema, name)].partition_columns.append(column)
        for table in tables:
            table.temporal = (table.schema, table.name) in temporal
            for key in table.unique_keys:
                key.nulls_equal = True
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

    def constraint_state(self, fk: ForeignKeyRef) -> list[str]:
        return [str(bool(x)) for x in self._foreign_key_flags(fk)]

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
        if error_code(exc) in _TRANSIENT:
            return True
        return isinstance(exc, pymssql.InterfaceError)

    def post_mask_advice(self) -> list[str]:
        return [
            "The transaction log and existing backups still contain original values: back up the masked "
            "database fresh, then shrink/rebuild the log before distributing it.",
            "Check temporal history tables, Change Data Capture and Change Tracking tables.",
            "Rebuild indexes (ALTER INDEX ALL ... REBUILD) to drop ghost records.",
        ]
