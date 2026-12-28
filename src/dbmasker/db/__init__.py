"""Database adapters."""

from __future__ import annotations

from dbmasker.db.base import Adapter
from dbmasker.models import ConnectionConfig


def create_adapter(config: ConnectionConfig) -> Adapter:
    # Imports are lazy so that one broken driver does not disable the other engines.
    if config.engine == "postgresql":
        from dbmasker.db.postgres import PostgresAdapter

        return PostgresAdapter(config)
    if config.engine == "mysql":
        from dbmasker.db.mysql import MySQLAdapter

        return MySQLAdapter(config)
    if config.engine == "mssql":
        from dbmasker.db.mssql import MSSQLAdapter

        return MSSQLAdapter(config)
    if config.engine == "oracle":
        from dbmasker.db.oracle import OracleAdapter

        return OracleAdapter(config)
    raise ValueError(f"Unknown engine: {config.engine}")


__all__ = ["Adapter", "create_adapter"]
