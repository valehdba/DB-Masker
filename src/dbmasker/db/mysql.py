"""MySQL 8 / MariaDB through PyMySQL."""

from __future__ import annotations

import ssl
from collections.abc import Sequence
from typing import Any

import pymysql
import pymysql.cursors

from dbmasker.db.base import PH, TEMP_KEY_COLUMN, Adapter, build_tables
from dbmasker.models import Column, ServerInfo, Table

_KINDS = {
    "char": "string", "varchar": "string", "tinytext": "string", "text": "string",
    "mediumtext": "string", "longtext": "string",
    "tinyint": "int", "smallint": "int", "mediumint": "int", "int": "int", "bigint": "int",
    "decimal": "decimal", "float": "float", "double": "float",
    "date": "date", "datetime": "datetime", "timestamp": "datetime",
    "binary": "binary", "varbinary": "binary", "blob": "binary", "json": "json", "bit": "bool",
}
_INT_MAX = {
    "tinyint": 2**7 - 1, "smallint": 2**15 - 1, "mediumint": 2**23 - 1,
    "int": 2**31 - 1, "bigint": 2**63 - 1,
}
_SYSTEM = ("mysql", "sys", "information_schema", "performance_schema")
_TEMP = "_dbmasker_batch"


class MySQLAdapter(Adapter):
    engine = "mysql"
    supports_temp_key = True

    def __init__(self, config):
        super().__init__(config)
        self._temp_for: tuple | None = None
        self._temp_allowed = True

    def connect(self) -> None:
        c = self.config
        kwargs: dict[str, Any] = {
            "host": c.host, "port": c.port, "user": c.user, "password": c.password,
            "database": c.database or None, "charset": "utf8mb4", "autocommit": False,
            "connect_timeout": c.connect_timeout, "program_name": "dbmasker",
            "client_flag": pymysql.constants.CLIENT.FOUND_ROWS,
        }
        if c.tls in ("require", "verify"):
            context = ssl.create_default_context(cafile=c.ca_file or None)
            if c.tls == "require":
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            kwargs["ssl"] = context
        self.conn = pymysql.connect(**kwargs)
        self._temp_for = None

    def set_lock_timeout(self, seconds: int) -> None:
        self.execute(f"SET SESSION innodb_lock_wait_timeout = {max(1, int(seconds))}")
        self.commit()

    def quote(self, identifier: str) -> str:
        return "`" + identifier.replace("`", "``") + "`"

    def server_info(self) -> ServerInfo:
        version, user, database = self.query("SELECT VERSION(), CURRENT_USER(), DATABASE()")[0]
        grants = " ".join(r[0] for r in self.query("SHOW GRANTS")).upper()
        is_super = "ALL PRIVILEGES ON *.*" in grants or " SUPER" in grants
        can_create = "ALL PRIVILEGES" in grants or "CREATE" in grants
        self.rollback()
        return ServerInfo(
            version=f"MySQL-compatible {version}", user=user, database=database or "",
            is_superuser=is_super, privilege_label="SUPER / full admin" if is_super else "normal user",
            can_create_table=can_create and bool(database),
            notes=[] if database else ["No database selected: enter one to enable crash-safe checkpoints."],
        )

    def default_schema(self) -> str:
        database = self.query("SELECT DATABASE()")[0][0]
        if not database:
            raise ValueError("Select a database in the connection settings.")
        return database

    def table_exists(self, schema: str, table: str) -> bool:
        return bool(
            self.query(
                f"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = {PH} "
                f"AND table_name = {PH}",
                (schema, table),
            )[0][0]
        )

    def _checkpoint_ddl(self, name: str) -> str:
        return (
            f"CREATE TABLE {name} (job_id VARCHAR(40) NOT NULL, table_name VARCHAR(300) NOT NULL, "
            "state TEXT, PRIMARY KEY (job_id, table_name)) ENGINE=InnoDB"
        )

    def list_tables(self, schemas: Sequence[str] | None = None) -> list[Table]:
        if not schemas and self.config.database:
            schemas = [self.config.database]
        if schemas:
            scope = f"IN ({', '.join(PH for _ in schemas)})"
            params: list[Any] = list(schemas)
        else:
            scope = f"NOT IN ({', '.join(PH for _ in _SYSTEM)})"
            params = list(_SYSTEM)
        columns = []
        for row in self.query(
            "SELECT c.table_schema, c.table_name, c.column_name, c.column_type, c.data_type, "
            "c.is_nullable, c.character_maximum_length, c.numeric_precision, c.numeric_scale, c.extra "
            "FROM information_schema.columns c JOIN information_schema.tables t "
            "ON t.table_schema = c.table_schema AND t.table_name = c.table_name "
            f"AND t.table_type = 'BASE TABLE' WHERE c.table_schema {scope} "
            "ORDER BY c.table_schema, c.table_name, c.ordinal_position",
            params,
        ):
            schema, table, name, column_type, data_type, nullable, length, precision, scale, extra = row
            data_type = data_type.lower()
            unsigned = "unsigned" in column_type.lower()
            int_max = _INT_MAX.get(data_type)
            if int_max and unsigned:
                int_max = int_max * 2 + 1
            columns.append((schema, table, Column(
                name=name, data_type=column_type, kind=_KINDS.get(data_type, "other"),
                nullable=nullable == "YES",
                max_length=int(length) if length is not None else None,
                precision=precision, scale=scale,
                generated="VIRTUAL GENERATED" in extra.upper() or "STORED GENERATED" in extra.upper(),
                int_max=int_max,
            )))
        keys = [
            (s, t, i, i == "PRIMARY", c)
            for s, t, i, c in self.query(
                "SELECT table_schema, table_name, index_name, column_name FROM information_schema.statistics "
                f"WHERE non_unique = 0 AND sub_part IS NULL AND table_schema {scope} "
                "ORDER BY 1, 2, 3, seq_in_index",
                params,
            )
            if c is not None
        ]
        fks = self._foreign_key_rows()
        triggers = self.query(
            "SELECT event_object_schema, event_object_table, trigger_name FROM information_schema.triggers "
            f"WHERE event_manipulation = 'UPDATE' AND event_object_schema {scope}",
            params,
        )
        stats = self.query(
            "SELECT table_schema, table_name, table_rows FROM information_schema.tables "
            f"WHERE table_schema {scope}",
            params,
        )
        self.rollback()
        return build_tables(columns, keys, fks, triggers, stats)

    def _foreign_key_rows(self) -> list[tuple]:
        return self.query(
            "SELECT table_schema, table_name, constraint_name, column_name, referenced_table_schema, "
            "referenced_table_name, referenced_column_name FROM information_schema.key_column_usage "
            "WHERE referenced_table_name IS NOT NULL ORDER BY 1, 2, 3, ordinal_position"
        )

    def _stream_cursor(self) -> Any:
        return self.conn.cursor(pymysql.cursors.SSCursor)

    def allow_reference_updates(self) -> None:
        # Session only: nothing in the schema changes, and nothing is left behind after a crash.
        self.execute("SET SESSION foreign_key_checks = 0")
        self.commit()

    def copy_checks(self) -> list:
        return [self._binary_log, self._histograms]

    def _binary_log(self, schema, table, columns) -> list[str]:
        if not self.query("SELECT @@log_bin")[0][0]:
            return []
        return ["binary logging is on: binlogs and replicas receive the changes and keep old values"]

    def _histograms(self, schema, table, columns) -> list[str]:
        rows = self.query(
            "SELECT column_name FROM information_schema.column_statistics "
            f"WHERE schema_name = {PH} AND table_name = {PH}",
            (schema, table),
        )
        names = sorted({r[0] for r in rows} & set(columns))
        if not names:
            return []
        return [f"histograms hold sample values of {', '.join(names)}: ANALYZE TABLE "
                f"{self.qualified(schema, table)} DROP HISTOGRAM ON {', '.join(map(self.quote, names))}"]

    def sample_rows(self, table: Table, columns: Sequence[str], limit: int) -> list[tuple]:
        select_list = self._select_list(table, columns)
        try:
            return self.query(
                f"SELECT {select_list} FROM {self.qualified(table.schema, table.name)} LIMIT {int(limit)}"
            )
        finally:
            self.rollback()

    def update_batch(self, table, key_cols, columns, rows) -> None:
        """Set-based update through a temporary table; row by row without that privilege."""
        if not rows:
            return
        if not self._temp_allowed:
            super().update_batch(table, key_cols, columns, rows)
            return
        target = self.qualified(table.schema, table.name)
        temp = f"{self.quote(table.schema)}.{self.quote(_TEMP)}"
        keys = [self.quote(c) for c in key_cols]
        cols = [self.quote(c) for c in columns]
        signature = (table.schema, table.name, tuple(key_cols), tuple(columns))
        try:
            if self._temp_for != signature:
                self.execute(f"DROP TEMPORARY TABLE IF EXISTS {temp}")
                self.execute(
                    f"CREATE TEMPORARY TABLE {temp} (INDEX ({', '.join(self._index_part(table, c) for c in key_cols)})) "
                    f"AS SELECT {', '.join(keys + cols)} FROM {target} LIMIT 0"
                )
                self._temp_for = signature
            else:
                self.execute(f"DELETE FROM {temp}")
        except pymysql.err.OperationalError as exc:
            if exc.args[0] not in (1044, 1142, 1227):  # no CREATE TEMPORARY TABLES privilege
                raise
            self._temp_allowed = False
            super().update_batch(table, key_cols, columns, rows)
            return
        marks = ", ".join(PH for _ in [*key_cols, *columns])
        self.execute_many(
            f"INSERT INTO {temp} ({', '.join(keys + cols)}) VALUES ({marks})",
            [(*key, *new) for key, new in rows],
        )
        join = " AND ".join(f"t.{k} = v.{k}" for k in keys)
        sets = ", ".join(f"t.{c} = v.{c}" for c in cols)
        # the batch comes first: scanning the target would lock rows of other workers
        self.execute(f"UPDATE {temp} v STRAIGHT_JOIN {target} t ON {join} SET {sets}")

    def _index_part(self, table: Table, column: str) -> str:
        col = table.column(column)
        if col is not None and "text" in col.data_type.lower():
            return f"{self.quote(column)}(191)"
        return self.quote(column)

    def add_temp_key(self, table: Table) -> None:
        self.execute(
            f"ALTER TABLE {self.qualified(table.schema, table.name)} "
            f"ADD COLUMN {self.quote(TEMP_KEY_COLUMN)} BIGINT NOT NULL AUTO_INCREMENT UNIQUE"
        )
        self.commit()

    def drop_temp_key(self, table: Table) -> None:
        self.execute(
            f"ALTER TABLE {self.qualified(table.schema, table.name)} "
            f"DROP COLUMN {self.quote(TEMP_KEY_COLUMN)}"
        )
        self.commit()

    def is_transient(self, exc: BaseException) -> bool:
        if isinstance(exc, pymysql.err.InterfaceError):
            return True
        if isinstance(exc, pymysql.err.OperationalError) and exc.args:
            return exc.args[0] in (1205, 1213, 2003, 2006, 2013, 2055)
        return False

    def post_mask_advice(self) -> list[str]:
        return [
            "Binary logs and undo still contain original values: purge binlogs on the masked copy "
            "and re-create replicas from it.",
            "Run OPTIMIZE TABLE on masked tables to rebuild pages that hold old row versions.",
            "Check audit/history tables filled by triggers for original values.",
        ]
