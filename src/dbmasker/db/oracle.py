"""Oracle 12.1+ through python-oracledb (thin mode; thick mode optional for older servers)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

import oracledb

from dbmasker.db import oracle_client
from dbmasker.db.base import PH, Adapter, build_tables
from dbmasker.models import Column, ForeignKeyRef, ServerInfo, Table

oracledb.defaults.fetch_lobs = False
oracledb.defaults.fetch_decimals = True

# owners to hide on servers that cannot say which accounts Oracle maintains (before 12.1)
_LEGACY_SYSTEM = (
    "ANONYMOUS", "APEX_030200", "APEX_PUBLIC_USER", "APPQOSSYS", "CTXSYS", "DBSNMP", "DIP", "DMSYS",
    "EXFSYS", "FLOWS_FILES", "MDDATA", "MDSYS", "MGMT_VIEW", "OLAPSYS", "ORACLE_OCM", "ORDDATA",
    "ORDPLUGINS", "ORDSYS", "OUTLN", "OWBSYS", "SI_INFORMTN_SCHEMA", "SPATIAL_CSW_ADMIN_USR",
    "SPATIAL_WFS_ADMIN_USR", "SYS", "SYSMAN", "SYSTEM", "TSMSYS", "WKSYS", "WK_TEST", "WKPROXY",
    "WMSYS", "XDB", "XS$NULL",
)


class OracleAdapter(Adapter):
    engine = "oracle"
    supports_row_id_stream = True
    key_kinds = ("int", "decimal", "string", "date", "datetime", "binary")
    version = 23  # major server version, read on connect

    def connect(self) -> None:
        c = self.config
        if c.oracle_client_dir:
            oracle_client.enable(c.oracle_client_dir)
        try:
            self._connect()
        except oracledb.Error as exc:
            code = getattr(exc.args[0] if exc.args else None, "full_code", "")
            if code == "ORA-03134":
                raise ValueError(f"{oracle_client.HELP}\n\nThe loaded Oracle Client is too new "
                                 "for this server.") from exc
            # the driver reports "server too old" wrapped in a general connection error
            if "DPY-3010" not in str(exc) or not oracledb.is_thin_mode():
                raise
            oracle_client.enable()  # the server is too old for the built-in driver
            self._connect()
        self.version = int(str(self.conn.version).split(".")[0])
        self.conn.module = "dbmasker"
        # ORDER BY and ">" must use the same rules, or keyset paging over text keys skips rows.
        self.execute("ALTER SESSION SET NLS_SORT = BINARY NLS_COMP = BINARY")

    def _connect(self) -> None:
        c = self.config
        dsn = c.dsn
        if not dsn:
            protocol = "tcps://" if c.tls in ("require", "verify") else ""
            dsn = f"{protocol}{c.host}:{c.port}/{c.database}"
        kwargs: dict[str, Any] = {"user": c.user, "password": c.password, "dsn": dsn}
        if c.sysdba:
            kwargs["mode"] = oracledb.AUTH_MODE_SYSDBA
        if oracledb.is_thin_mode():
            kwargs["tcp_connect_timeout"] = c.connect_timeout
            if c.tls == "require":
                kwargs["ssl_server_dn_match"] = False
        self.conn = oracledb.connect(**kwargs)

    def set_lock_timeout(self, seconds: int) -> None:
        # Only DDL waits can be bounded. The driver's call_timeout is deliberately not used:
        # in thin mode it drops the connection while large CLOB batches are being sent.
        if self.version >= 11:
            self.execute(f"ALTER SESSION SET ddl_lock_timeout = {int(seconds)}")

    def _render(self, sql: str, has_params: bool) -> str:
        parts = sql.split(PH)
        out = parts[0]
        for i, part in enumerate(parts[1:], start=1):
            out += f":{i}{part}"
        return out

    def execute_many(self, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        if not rows:
            return
        # Several large values in one statement fail with ORA-24816 unless bound as LOBs.
        large = [
            any(isinstance(row[i], str) and len(row[i].encode("utf-8", "replace")) > 4000 for row in rows)
            for i in range(len(rows[0]))
        ]
        if any(large):  # temporary LOBs, freed when the objects go out of scope
            rows = [
                [self.conn.createlob(oracledb.DB_TYPE_CLOB, value)
                 if big and isinstance(value, str) and value else value
                 for big, value in zip(large, row, strict=True)]
                for row in rows
            ]
        cursor = self.conn.cursor()
        try:
            if any(large):
                cursor.setinputsizes(*[oracledb.DB_TYPE_CLOB if big else None for big in large])
            cursor.executemany(self._render(sql, True), [tuple(r) for r in rows])
        finally:
            cursor.close()

    def quote(self, identifier: str) -> str:
        if '"' in identifier or "\x00" in identifier:
            raise ValueError(f"Unsupported identifier: {identifier!r}")
        return f'"{identifier}"'

    def fold(self, identifier: str) -> str:
        return identifier.upper()

    def server_info(self) -> ServerInfo:
        user, database = self.query(
            "SELECT SYS_CONTEXT('USERENV','SESSION_USER'), SYS_CONTEXT('USERENV','DB_NAME') FROM dual"
        )[0]
        roles = {r[0] for r in self.query("SELECT role FROM session_roles")}
        privileges = {r[0] for r in self.query("SELECT privilege FROM session_privs")}
        sysdba = bool(self.config.sysdba)
        is_super = sysdba or "DBA" in roles
        label = "SYSDBA" if sysdba else ("DBA role" if "DBA" in roles else "normal user")
        notes = []
        if sysdba or user == "SYS":
            notes.append(
                "Connected as SYSDBA: Oracle-maintained schemas are hidden from the scan. "
                "Prefer a dedicated account for masking whenever possible."
            )
        return ServerInfo(
            version=f"Oracle {self.conn.version}", user=user, database=database, is_superuser=is_super,
            privilege_label=label, can_create_table="CREATE TABLE" in privileges or sysdba, notes=notes,
        )

    def default_schema(self) -> str:
        return self.query("SELECT SYS_CONTEXT('USERENV','CURRENT_SCHEMA') FROM dual")[0][0]

    def table_exists(self, schema: str, table: str) -> bool:
        return bool(
            self.query(
                f"SELECT COUNT(*) FROM all_tables WHERE owner = {PH} AND table_name = {PH}", (schema, table)
            )[0][0]
        )

    def has_column(self, schema: str, table: str, column: str) -> bool:
        return bool(
            self.query(
                f"SELECT COUNT(*) FROM all_tab_columns WHERE owner = {PH} AND table_name = {PH} "
                f"AND column_name = {PH}",
                (schema, table, column),
            )[0][0]
        )

    def _checkpoint_ddl(self, name: str) -> str:
        # column names are created unquoted, so the lower-case SQL in the base class still matches
        return (
            f"CREATE TABLE {name} (job_id VARCHAR2(40) NOT NULL, table_name VARCHAR2(300) NOT NULL, "
            "state VARCHAR2(4000), PRIMARY KEY (job_id, table_name))"
        )

    def _owner_scope(self, column: str, schemas: Sequence[str] | None) -> tuple[str, list[Any]]:
        if self.version >= 12:
            sql = f"{column} IN (SELECT username FROM all_users WHERE oracle_maintained = 'N')"
        else:
            names = ", ".join(f"'{name}'" for name in _LEGACY_SYSTEM)
            sql = f"{column} NOT IN ({names})"
        if not schemas:
            return sql, []
        return sql + f" AND {column} IN ({', '.join(PH for _ in schemas)})", list(schemas)

    def list_tables(self, schemas: Sequence[str] | None = None) -> list[Table]:
        schemas = [s.upper() if s.islower() else s for s in schemas] if schemas else None
        scope, params = self._owner_scope("t.owner", schemas)
        tables_join = (
            "FROM all_tables t LEFT JOIN all_mviews mv ON mv.owner = t.owner AND mv.mview_name = t.table_name "
        )
        table_filter = (
            f"{scope} AND mv.mview_name IS NULL AND t.nested = 'NO' AND t.secondary = 'N' "
            "AND (t.iot_type IS NULL OR t.iot_type = 'IOT') AND t.table_name NOT LIKE 'BIN$%'"
        )
        # virtual columns arrived in 11g
        virtual_column = "c.virtual_column" if self.version >= 11 else "'NO'"
        columns = []
        for row in self.query(
            "SELECT c.owner, c.table_name, c.column_name, c.data_type, c.nullable, c.char_length, "
            f"c.data_length, c.char_used, c.data_precision, c.data_scale, {virtual_column} "
            f"{tables_join} JOIN all_tab_cols c ON c.owner = t.owner AND c.table_name = t.table_name "
            f"AND c.hidden_column = 'NO' WHERE {table_filter} ORDER BY c.owner, c.table_name, c.column_id",
            params,
        ):
            owner, table, name, data_type, nullable, char_length, data_length, char_used = row[:8]
            precision, scale, virtual = row[8:]
            base_type = data_type.split("(")[0]
            max_length, byte_length, int_max, text = None, False, None, data_type
            if base_type in ("VARCHAR2", "CHAR", "NVARCHAR2", "NCHAR"):
                kind = "string"
                byte_length = char_used == "B"
                max_length = int(data_length if byte_length else char_length)
                text = f"{data_type}({max_length}{' BYTE' if byte_length else ''})"
            elif base_type in ("CLOB", "NCLOB"):
                kind = "string"
            elif base_type == "NUMBER":
                kind = "int" if scale is not None and int(scale) == 0 else "decimal"
                if precision is not None:
                    text = f"NUMBER({int(precision)},{int(scale or 0)})"
                    if kind == "int":
                        int_max = 10 ** int(precision) - 1
            elif base_type in ("BINARY_FLOAT", "BINARY_DOUBLE", "FLOAT"):
                kind = "float"
            elif base_type == "DATE":
                kind = "datetime"  # Oracle DATE carries a time part
            elif base_type == "TIMESTAMP":
                kind = "datetime"
            elif base_type == "JSON":
                kind = "json"
            elif base_type == "XMLTYPE":
                kind = "xml"
            elif base_type == "RAW":
                kind = "binary"
            else:
                kind = "other"
            columns.append((owner, table, Column(
                name=name, data_type=text, kind=kind, nullable=nullable == "Y", max_length=max_length,
                byte_length=byte_length,
                precision=int(precision) if precision is not None else None,
                scale=int(scale) if scale is not None else None,
                # the catalog calls XMLTYPE columns virtual because of how they are stored
                generated=virtual == "YES" and kind != "xml", int_max=int_max,
            )))
        keys = self.query(
            "SELECT i.table_owner, i.table_name, i.index_name, "
            "CASE WHEN p.constraint_name IS NULL THEN 0 ELSE 1 END, ic.column_name "
            "FROM all_indexes i JOIN all_ind_columns ic ON ic.index_owner = i.owner "
            "AND ic.index_name = i.index_name "
            "LEFT JOIN all_constraints p ON p.owner = i.table_owner AND p.table_name = i.table_name "
            "AND p.index_name = i.index_name AND p.constraint_type = 'P' "
            f"WHERE i.uniqueness = 'UNIQUE' AND i.index_type = 'NORMAL' "
            f"AND {self._owner_scope('i.table_owner', schemas)[0]} "
            "ORDER BY 1, 2, 3, ic.column_position",
            params,
        )
        fks = self._foreign_key_rows()
        triggers = self.query(
            "SELECT table_owner, table_name, trigger_name FROM all_triggers WHERE status = 'ENABLED' "
            f"AND triggering_event LIKE '%UPDATE%' AND {self._owner_scope('table_owner', schemas)[0]}",
            params,
        )
        stats = self.query(f"SELECT t.owner, t.table_name, t.num_rows FROM all_tables t WHERE {scope}", params)
        return build_tables(columns, keys, fks, triggers, stats)

    def _foreign_key_rows(self) -> list[tuple]:
        return self.query(
            "SELECT c.owner, c.table_name, c.constraint_name, cc.column_name, r.owner, r.table_name, "
            "rc.column_name FROM all_constraints c "
            "JOIN all_cons_columns cc ON cc.owner = c.owner AND cc.constraint_name = c.constraint_name "
            "JOIN all_constraints r ON r.owner = c.r_owner AND r.constraint_name = c.r_constraint_name "
            "JOIN all_cons_columns rc ON rc.owner = r.owner AND rc.constraint_name = r.constraint_name "
            "AND rc.position = cc.position "
            f"WHERE c.constraint_type = 'R' AND c.status = 'ENABLED' AND {self._owner_scope('c.owner', None)[0]} "
            "ORDER BY 1, 2, 3, cc.position"
        )

    def _constraint_flags(self, fk: ForeignKeyRef) -> tuple:
        return self.query(
            f"SELECT status, validated FROM all_constraints WHERE owner = {PH} AND table_name = {PH} "
            f"AND constraint_name = {PH}",
            (fk.schema, fk.table, fk.name),
        )[0]

    def suspend_statement(self, fk: ForeignKeyRef) -> tuple[str, str]:
        target = f"ALTER TABLE {self.qualified(fk.schema, fk.table)}"
        name = self.quote(fk.name)
        validate = "VALIDATE" if self._constraint_flags(fk)[1] == "VALIDATED" else "NOVALIDATE"
        return f"{target} DISABLE CONSTRAINT {name}", f"{target} ENABLE {validate} CONSTRAINT {name}"

    def constraint_active(self, fk: ForeignKeyRef) -> bool:
        return self._constraint_flags(fk)[0] == "ENABLED"

    def _read_expr(self, table: Table, column: str) -> str:
        found = table.column(column)
        name = self.quote(column)
        if found is not None and found.kind == "json":
            return f"JSON_SERIALIZE({name} RETURNING CLOB) AS {name}"
        if found is not None and found.kind == "xml":
            if self.version < 11:
                return f"XMLTYPE.getClobVal({name}) AS {name}"
            return f"XMLSERIALIZE(CONTENT {name} AS CLOB) AS {name}"
        return name

    def _value_mark(self, table: Table, column: str) -> str:
        found = table.column(column)
        if found is not None and found.kind == "xml":
            return f"XMLTYPE({PH})"
        return PH

    def _prefix_expr(self, table: Table, column: str, chars: int) -> str:
        found = table.column(column)
        expression = self.quote(column)
        if found is not None and found.kind in ("json", "xml"):
            expression = self._read_expr(table, column).rsplit(" AS ", 1)[0]
        elif found is not None and "LOB" not in found.data_type:
            return f"SUBSTR({expression}, 1, {int(chars)})"
        return f"DBMS_LOB.SUBSTR({expression}, {int(chars)}, 1)"

    def _first_rows_sql(self, select_list: str, source: str, limit: int) -> str:
        return f"SELECT {select_list} FROM {source} WHERE ROWNUM <= {int(limit)}"

    def copy_checks(self) -> list:
        return [self._materialized_views, self._flashback_archive, self._statistics]

    def _materialized_views(self, schema, table, columns) -> list[str]:
        rows = self.query(
            "SELECT owner, name FROM all_dependencies WHERE type = 'MATERIALIZED VIEW' "
            f"AND referenced_type = 'TABLE' AND referenced_owner = {PH} AND referenced_name = {PH}",
            (schema, table),
        )
        return [f"materialized view {o}.{n} may keep old values: refresh it completely after masking"
                for o, n in rows if (o, n) != (schema, table)]

    def _flashback_archive(self, schema, table, columns) -> list[str]:
        rows = self.query(
            f"SELECT flashback_archive_name FROM all_flashback_archive_tables "
            f"WHERE owner_name = {PH} AND table_name = {PH}",
            (schema, table),
        ) if self._has_view("ALL_FLASHBACK_ARCHIVE_TABLES") else self.query(
            f"SELECT flashback_archive_name FROM dba_flashback_archive_tables "
            f"WHERE owner_name = {PH} AND table_name = {PH}",
            (schema, table),
        )
        return [f"flashback archive '{r[0]}' keeps the history of this table with original values"
                for r in rows]

    def _has_view(self, name: str) -> bool:
        return bool(self.query(f"SELECT COUNT(*) FROM all_views WHERE view_name = {PH}", (name,))[0][0])

    def _statistics(self, schema, table, columns) -> list[str]:
        rows = self.query(
            f"SELECT column_name FROM all_tab_col_statistics WHERE owner = {PH} AND table_name = {PH} "
            "AND low_value IS NOT NULL",
            (schema, table),
        )
        names = sorted({r[0] for r in rows} & set(columns))
        if not names:
            return []
        return [f"optimizer statistics hold low, high and histogram values of {', '.join(names)}: "
                f"DBMS_STATS.GATHER_TABLE_STATS('{schema}', '{table}', no_invalidate => FALSE) after masking"]

    def sample_rows(self, table: Table, columns: Sequence[str], limit: int) -> list[tuple]:
        select_list = self._select_list(table, columns)
        source = self.qualified(table.schema, table.name)
        first = (f"FETCH FIRST {int(limit)} ROWS ONLY" if self.version >= 12
                 else f"WHERE ROWNUM <= {int(limit)}")
        return self.query(f"SELECT {select_list} FROM {source} {first}")

    def _limit_sql(self, select_list, source, where, order, limit) -> str:
        where_sql = f" WHERE {where}" if where else ""
        ordered = f"SELECT {select_list} FROM {source}{where_sql} ORDER BY {order}"
        if self.version >= 12:
            return f"{ordered} FETCH FIRST {int(limit)} ROWS ONLY"
        return f"SELECT * FROM ({ordered}) WHERE ROWNUM <= {int(limit)}"

    def _key_offset_sql(self, select_list, source, where, order, skip) -> str:
        where_sql = f" WHERE {where}" if where else ""
        ordered = f"SELECT {select_list} FROM {source}{where_sql} ORDER BY {order}"
        return (f"SELECT {select_list} FROM (SELECT s.*, ROWNUM AS dbmasker_rn FROM ({ordered}) s "
                f"WHERE ROWNUM <= {int(skip) + 1}) WHERE dbmasker_rn = {int(skip) + 1}")

    def stream_row_ids(
        self, table: Table, columns: Sequence[str], size: int
    ) -> Iterator[list[tuple[tuple, tuple]]]:
        select_list = self._select_list(table, columns)
        cursor = self.conn.cursor()
        cursor.arraysize = size
        try:
            cursor.execute(
                f"SELECT ROWIDTOCHAR(ROWID), {select_list} FROM {self.qualified(table.schema, table.name)}"
            )
            while True:
                rows = cursor.fetchmany(size)
                if not rows:
                    return
                yield [((r[0],), tuple(r[1:])) for r in rows]
        finally:
            try:
                cursor.close()
            except oracledb.Error:
                pass

    def update_by_row_id(
        self, table: Table, columns: Sequence[str], rows: Sequence[tuple[tuple, tuple]]
    ) -> None:
        sets = ", ".join(f"{self.quote(c)} = {self._value_mark(table, c)}" for c in columns)
        sql = (
            f"UPDATE {self.qualified(table.schema, table.name)} SET {sets} WHERE ROWID = CHARTOROWID({PH})"
        )
        self.execute_many(sql, [(*new, *rid) for rid, new in rows])

    def is_transient(self, exc: BaseException) -> bool:
        if not isinstance(exc, oracledb.Error):
            return False
        error = exc.args[0] if exc.args else None
        code = getattr(error, "full_code", "")
        if getattr(error, "isrecoverable", False):
            return True
        return code in {
            "ORA-00054", "ORA-00060", "ORA-03113", "ORA-03114", "ORA-03135", "ORA-12170",
            "ORA-12541", "ORA-00028", "ORA-01033", "ORA-01089", "ORA-12514", "DPY-6005", "DPY-1001", "DPY-4011", "DPY-4024", "DPI-1067", "DPI-1080",
        }

    def post_mask_advice(self) -> list[str]:
        return [
            "Original values remain in undo, redo/archive logs, flashback data and the recyclebin: "
            "disable Flashback and purge the recyclebin on the masked copy, and do not ship archive logs.",
            "ALTER TABLE ... MOVE (then rebuild indexes) to remove old values from data blocks.",
            "Check materialized views, audit tables, Data Pump dumps and RMAN backups of the source.",
        ]
