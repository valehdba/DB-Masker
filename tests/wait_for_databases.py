"""Wait until every database configured through DBMASKER_TEST_* accepts connections."""

import os
import sys
import time

from test_integration import ENGINES, make_config

from dbmasker.db import create_adapter


def ensure_mssql_database() -> None:
    config = make_config("mssql")
    name, config.database = config.database, "master"
    with create_adapter(config) as adapter:
        adapter.conn.autocommit(True)
        adapter.execute(f"IF DB_ID('{name}') IS NULL CREATE DATABASE [{name}]")


def grant_oracle_catalog() -> None:
    """The identity checks read V$DATABASE and other catalog views."""
    config = make_config("oracle")
    owner, config.user, config.sysdba = config.user, "sys", True
    with create_adapter(config) as adapter:
        adapter.execute(f"GRANT SELECT_CATALOG_ROLE TO {owner}")


def main() -> int:
    deadline = time.monotonic() + 600
    configured = [e for e in ENGINES if os.environ.get(f"DBMASKER_TEST_{e.upper()}")]
    if not configured:
        print("no DBMASKER_TEST_* variable is set", file=sys.stderr)
        return 1
    for engine in configured:
        while True:
            try:
                if engine == "mssql":
                    ensure_mssql_database()
                if engine == "oracle":
                    grant_oracle_catalog()
                with create_adapter(make_config(engine)) as adapter:
                    print(adapter.server_info().version, flush=True)
                break
            except Exception as exc:
                if time.monotonic() > deadline:
                    print(f"{engine} is not reachable: {exc}", file=sys.stderr)
                    return 1
                time.sleep(5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
