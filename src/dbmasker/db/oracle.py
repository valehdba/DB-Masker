"""Oracle 12.1+ through python-oracledb (thin mode; thick mode optional for older servers)."""

from __future__ import annotations

import ssl
from collections.abc import Iterator, Sequence
from typing import Any

import oracledb

from dbmasker.db import oracle_client
from dbmasker.db.base import PH, Adapter, build_tables
from dbmasker.db.checks import NOT_APPLICABLE, PASS, UNKNOWN, Capability, Identity
from dbmasker.errors import InputError, SafeError
from dbmasker.models import Column, ForeignKeyRef, ServerInfo, SpecialIndex, Table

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
                raise SafeError(f"{oracle_client.HELP}\n\nThe loaded Oracle Client is too new "
                                 "for this server.") from exc
            # the driver reports "server too old" wrapped in a general connection error
            if "DPY-3010" not in str(exc) or not oracledb.is_thin_mode():
                raise
            oracle_client.enable()  # the server is too old for the built-in driver
            self._connect()
        self.release = tuple(int(n) for n in str(self.conn.version).split(".") if n.isdigit())
        self.version = self.release[0]
        self.conn.module = "dbmasker"
        # ORDER BY and ">" must use the same rules, or keyset paging over text keys skips rows.
        self.execute("ALTER SESSION SET NLS_SORT = BINARY NLS_COMP = BINARY")

    def _connect(self) -> None:
        c = self.config
        dsn = c.dsn
        if not dsn:
            protocol = "tcps://" if c.tls in ("require", "verify") else ""
            dsn = f"{protocol}{c.host}:{c.port}/{c.database}"
            if c.sid and not c.database:
                dsn = oracledb.makedsn(c.host, c.port, sid=c.sid)
        kwargs: dict[str, Any] = {"user": c.user, "password": c.password, "dsn": dsn}
        if c.sysdba:
            kwargs["mode"] = oracledb.AUTH_MODE_SYSDBA
        if oracledb.is_thin_mode():
            kwargs["tcp_connect_timeout"] = c.connect_timeout
            if c.wallet_dir:
                kwargs.update(config_dir=c.wallet_dir, wallet_location=c.wallet_dir)
            if c.tls == "require":
                kwargs["ssl_server_dn_match"] = False
        if c.tls == "verify":
            if c.dsn and "tcps" not in c.dsn.lower():
                raise SafeError("certificate verification was requested, but this DSN does not use TCPS")
            if not oracledb.is_thin_mode():
                raise SafeError("with Oracle Client, certificates are verified by its own wallet and "
                                "sqlnet.ora: this application cannot enforce it, so the connection is refused")
            kwargs["ssl_context"] = ssl.create_default_context(cafile=c.ca_file or None)
            kwargs["ssl_server_dn_match"] = True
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
            raise InputError(f"Unsupported identifier: {identifier!r}")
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

    def _context(self, name: str) -> str:
        return str(self.query(f"SELECT SYS_CONTEXT('USERENV', '{name}') FROM dual")[0][0] or "")

    _facts = (("character set", "SELECT value FROM nls_database_parameters WHERE parameter = 'NLS_CHARACTERSET'"),
              ("open mode", "SELECT open_mode FROM v$database"),
              ("database role", "SELECT database_role FROM v$database"),
              ("rac", "SELECT value FROM v$parameter WHERE name = 'cluster_database'"),
              ("edition", "SELECT banner FROM v$version WHERE banner LIKE 'Oracle%'"))

    def server_facts(self) -> dict[str, str]:
        mode = "thin" if oracledb.is_thin_mode() else "thick"
        client = "not used" if mode == "thin" else ".".join(map(str, oracledb.clientversion()))
        return {"driver mode": mode, "client version": client, **super().server_facts()}

    def compatibility(self) -> tuple[bool, str]:
        text = f"python-oracledb {oracledb.__version__}, server {self.conn.version}"
        if oracledb.is_thin_mode():
            return False, f"{text}, thin mode (12.1 and later)"
        client = ".".join(map(str, oracledb.clientversion()))
        need = "Instant Client 11.2" if self.version < 11 else "Instant Client 11.2 to 19"
        return self.version < 11, f"{text}, Oracle Client {client}. Oracle {self.version} needs {need}" + (
            ": this version has not been tested here" if self.version < 11 else "")

    def update_rights(self, tables: Sequence[Table]) -> tuple[int | None, int]:
        if self.config.sysdba or self._has_privilege("UPDATE ANY TABLE"):
            return len(tables), 0
        user = self.default_schema()
        granted = {(r[0], r[1]) for r in self.query(
            "SELECT table_schema, table_name FROM all_tab_privs WHERE privilege = 'UPDATE'")}
        can = sum(t.schema == user or (t.schema, t.name) in granted for t in tables)
        return can, len(tables) - can

    def table_facts(self, schemas: Sequence[str] | None = None) -> dict:
        # blocks are from the last statistics: dba_segments needs more rights than most accounts have
        return {(s, t): (int(blocks) * 8192 if blocks else None, str(seen)[:16] if seen else "")
                for s, t, blocks, seen in self.query(
                    "SELECT owner, table_name, blocks, last_analyzed FROM all_tables")}

    def views(self, schemas: Sequence[str] | None = None) -> list[tuple[str, str, str]]:
        where, params = self._owner_scope("owner", schemas)
        rows = self.query(f"SELECT owner, view_name, 'view' FROM all_views WHERE {where} ORDER BY 1, 2", params)
        rows += self.query(f"SELECT owner, mview_name, 'materialized view' FROM all_mviews WHERE {where} ORDER BY 1, 2",
                           params)
        return rows

    def _index_rows(self, table: Table) -> list[tuple]:
        return self.query(
            "SELECT i.index_name, CASE i.uniqueness WHEN 'UNIQUE' THEN 1 ELSE 0 END, c.column_name "
            "FROM all_indexes i JOIN all_ind_columns c ON c.index_owner = i.owner AND c.index_name = i.index_name "
            f"WHERE i.table_owner = {PH} AND i.table_name = {PH} ORDER BY i.index_name, c.column_position",
            (table.schema, table.name))

    def identity(self) -> Identity:
        unknown: list[str] = []
        fields: dict[str, str] = {}
        role, writable = "unknown", None
        unique = "db_unique_name" if self.version >= 10 else "name"
        try:
            dbid, name, mode, db_role, unique_name = self.query(
                f"SELECT dbid, name, open_mode, database_role, {unique} FROM v$database")[0]
            fields = {"dbid": str(int(dbid)), "name": str(name), "unique_name": str(unique_name)}
            role = "primary" if db_role == "PRIMARY" else "replica"
            writable = mode == "READ WRITE"
        except oracledb.Error as exc:
            self._raise_if_lost(exc)
            unknown.append("V$DATABASE")
        if self.version >= 12 and self._context("CDB_NAME"):
            container = self._context("CON_NAME")
            fields["container"] = container
            if container == "CDB$ROOT":
                unknown.append("a pluggable database (connected to CDB$ROOT)")
            else:
                try:
                    pdb = self.query("SELECT dbid, open_mode FROM v$pdbs WHERE con_id = "
                                     "TO_NUMBER(SYS_CONTEXT('USERENV', 'CON_ID'))")[0]
                    fields["container_dbid"] = str(int(pdb[0]))
                    writable = bool(writable) and pdb[1] == "READ WRITE"
                except (oracledb.Error, IndexError) as exc:
                    self._raise_if_lost(exc)
                    unknown.append("V$PDBS")
        if self.version >= 10:
            node = {"host": self._context("SERVER_HOST"), "instance": self._context("INSTANCE_NAME")}
        else:
            try:
                row = self.query("SELECT host_name, instance_name FROM v$instance")[0]
                node = {"host": str(row[0]), "instance": str(row[1])}
            except oracledb.Error as exc:
                self._raise_if_lost(exc)
                node = {}
                unknown.append("V$INSTANCE")
        return Identity(self.engine, fields, node, role, writable, unknown, str(self.conn.version))

    def visibility_checks(self) -> list:
        return [self._check_row_visibility, self._check_redaction]

    def write_checks(self) -> list:
        return [self._check_triggers, self._check_partition_key, self._check_materialized_views,
                self._check_flashback_archive]

    def database_checks(self) -> list:
        return [self._check_outbound, self._check_external_replication]

    def _readable(self, *views: str) -> str | None:
        """The first of these dictionary views this account can read."""
        for view in views:
            try:
                self.query(f"SELECT 1 FROM {view} WHERE 1 = 0")
                return view
            except oracledb.Error:
                continue
        return None

    def _has_privilege(self, name: str) -> bool:
        return bool(self.query(f"SELECT COUNT(*) FROM session_privs WHERE privilege = {PH}", (name,))[0][0])

    def _hidden(self, check: str, view: str) -> Capability:
        return Capability(check, UNKNOWN, f"{view} is not readable by this account (SELECT_CATALOG_ROLE)",
                          acknowledgeable=check not in self.mandatory_checks)

    def _check_row_visibility(self, table: Table) -> Capability:
        # policies are listed for every table this account can reach
        rows = self.query(f"SELECT policy_name FROM all_policies WHERE object_owner = {PH} AND object_name = {PH} "
                          "AND enable = 'YES' AND (sel = 'YES' OR upd = 'YES')", (table.schema, table.name))
        if rows and (self.config.sysdba or self._has_privilege("EXEMPT ACCESS POLICY")):
            return Capability("row_visibility", PASS, "VPD policies exist, but this account is exempt")
        return self._found("row_visibility", [r[0] for r in rows],
                           "VPD policies may hide rows or columns (disable them on the copy, or use an account "
                           "with EXEMPT ACCESS POLICY)", "no VPD policy")

    def _check_redaction(self, table: Table) -> Capability:
        if self.release < (11, 2, 0, 4):  # neither the feature nor its views exist
            return Capability("redaction", NOT_APPLICABLE, "no data redaction before Oracle 11.2.0.4")
        if self.config.sysdba or self._has_privilege("EXEMPT REDACTION POLICY"):
            return Capability("redaction", PASS, "this account always reads real values")
        if not self._readable("redaction_policies"):
            return self._hidden("redaction", "REDACTION_POLICIES")
        rows = self.query(f"SELECT policy_name FROM redaction_policies WHERE object_owner = {PH} "
                          f"AND object_name = {PH} AND TRIM(enable) = 'YES'", (table.schema, table.name))
        result = self._found("redaction", [r[0] for r in rows],
                             "data redaction hides real values from this account", "no redaction policy")
        result.acknowledgeable = False
        return result

    def _check_triggers(self, table: Table, columns: Sequence[str]) -> Capability:
        view = self._readable("dba_triggers")
        if table.triggers or view is None:
            own = table.schema == self._context("SESSION_USER") or self._has_privilege("CREATE ANY TRIGGER")
            if table.triggers or own:
                return super()._check_triggers(table, columns)
            return self._hidden("triggers", "DBA_TRIGGERS")
        rows = self.query(f"SELECT trigger_name FROM {view} WHERE table_owner = {PH} AND table_name = {PH} "
                          "AND status = 'ENABLED' AND triggering_event LIKE '%UPDATE%'",
                          (table.schema, table.name))
        return self._found("triggers", [r[0] for r in rows],
                           "UPDATE triggers may copy original values elsewhere, disable them on the copy",
                           "no enabled UPDATE trigger")

    def _check_materialized_views(self, table: Table, columns: Sequence[str]) -> Capability:
        view = self._readable("dba_dependencies")
        rows = self.query(
            f"SELECT owner, name FROM {view or 'all_dependencies'} WHERE type = 'MATERIALIZED VIEW' "
            f"AND referenced_type = 'TABLE' AND referenced_owner = {PH} AND referenced_name = {PH}",
            (table.schema, table.name))
        names = [f"{o}.{n}" for o, n in rows if (o, n) != (table.schema, table.name)]
        if not names and view is None:
            return self._hidden("materialized_views", "DBA_DEPENDENCIES")
        return self._found("materialized_views", names, "materialized views keep original values until refreshed",
                           "no materialized view reads this table")

    def _check_flashback_archive(self, table: Table, columns: Sequence[str]) -> Capability:
        if self.version < 11:
            return Capability("flashback_archive", NOT_APPLICABLE, "no flashback archive before Oracle 11g")
        view = self._readable("dba_flashback_archive_tables")
        if view is None:
            return self._hidden("flashback_archive", "DBA_FLASHBACK_ARCHIVE_TABLES")
        rows = self.query(f"SELECT flashback_archive_name FROM {view} WHERE owner_name = {PH} AND table_name = {PH}",
                          (table.schema, table.name))
        return self._found("flashback_archive", [r[0] for r in rows], "the archive keeps every original value",
                           "no flashback archive")

    def _check_outbound(self) -> Capability:
        view = self._readable("dba_db_links")
        links = self.query(f"SELECT COUNT(*) FROM {view or 'all_db_links'}")[0][0]
        found = [f"{links} database link(s)"]
        jobs = self._readable("dba_scheduler_jobs") if self.version >= 10 else self._readable("dba_jobs")
        if jobs:
            enabled = "enabled = 'TRUE'" if self.version >= 10 else "broken = 'N'"
            owner = "owner" if self.version >= 10 else "schema_user"
            count = self.query(f"SELECT COUNT(*) FROM {jobs} WHERE {enabled} AND "
                               f"{self._owner_scope(owner, None)[0]}")[0][0]
            found.append(f"{count} enabled job(s)")
        active = [f for f in found if not f.startswith("0 ")]
        if not active and (view is None or jobs is None):
            return self._hidden("outbound", "DBA_DB_LINKS or DBA_SCHEDULER_JOBS")
        return self._found("outbound", active, "this database can reach other systems",
                           "no database link and no enabled job")

    def _check_external_replication(self) -> Capability:
        return Capability("external_replication", UNKNOWN,
                          "SQL cannot show GoldenGate or other external capture: the target approval must "
                          "record who confirmed the isolation", acknowledgeable=True)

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
        comments = {
            (owner, table, column): text for owner, table, column, text in self.query(
                "SELECT owner, table_name, column_name, comments FROM all_col_comments "
                f"WHERE comments IS NOT NULL AND {self._owner_scope('owner', schemas)[0]}", params)
        }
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
                comment=comments.get((owner, table, name), ""),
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
        tables = build_tables(columns, keys, fks, triggers, stats)
        by_name = {(t.schema, t.name): t for t in tables}
        for owner, name, column in self.query(
            "SELECT owner, name, column_name FROM all_part_key_columns WHERE object_type LIKE 'TABLE%' "
            f"AND {self._owner_scope('owner', schemas)[0]} UNION ALL "
            "SELECT owner, name, column_name FROM all_subpart_key_columns WHERE object_type LIKE 'TABLE%' "
            f"AND {self._owner_scope('owner', schemas)[0]}", [*params, *params],
        ):
            if (owner, name) in by_name:
                by_name[(owner, name)].partitioned = True
                by_name[(owner, name)].partition_columns.append(column)
        for owner, name, index, kind in self.query(
            "SELECT table_owner, table_name, index_name, index_type FROM all_indexes "
            "WHERE uniqueness = 'UNIQUE' AND index_type LIKE 'FUNCTION%' "
            f"AND {self._owner_scope('table_owner', schemas)[0]}", params,
        ):
            if (owner, name) in by_name:
                by_name[(owner, name)].special_indexes.append(SpecialIndex(index, str(kind).lower()))
        return tables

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

    def constraint_state(self, fk: ForeignKeyRef) -> list[str]:
        return [str(x) for x in self._constraint_flags(fk)]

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
        return f"SELECT {select_list} FROM {source} {'AND' if ' WHERE ' in source else 'WHERE'} ROWNUM <= {int(limit)}"

    def partitions(self, table: Table) -> list[str]:
        name = self.qualified(table.schema, table.name)
        return [f"{name} PARTITION ({self.quote(row[0])})" for row in self.query(
            f"SELECT partition_name FROM all_tab_partitions WHERE table_owner = {PH} AND table_name = {PH} "
            "ORDER BY partition_position", (table.schema, table.name))]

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
