"""SYSDBA and least-privilege accounts (needs the admin accounts of test_integration)."""

import secrets

import pytest
from support import ApprovedRunner
from test_integration import ENGINES, Db, options

from dbmasker.db import create_adapter
from dbmasker.detect.scanner import scan
from dbmasker.models import ConnectionConfig, MaskPlan, MaskRule, TablePlan

ROWS = 1500


def make_limited_user(db, password):
    """A user that may read and update the one table, and read who the server is."""
    run, table = db.adapter.execute, db.t("dbm_t_priv")
    # logins belong to the server: test runs in two databases must not share one
    user = "dbm_t_low2" if "dbm2" in (db.config.database, db.config.user) else "dbm_t_low"
    if db.engine == "postgresql":
        if db.adapter.query(f"SELECT COUNT(*) FROM pg_roles WHERE rolname = '{user}'")[0][0]:
            run(f"DROP OWNED BY {user}")
            run(f"DROP ROLE {user}")
        run(f"CREATE ROLE {user} LOGIN PASSWORD '{password}'")
        run(f"GRANT SELECT, UPDATE ON {table} TO {user}")
        name = user
    elif db.engine == "mysql":
        run(f"DROP USER IF EXISTS '{user}'@'%%'")
        run(f"CREATE USER '{user}'@'%%' IDENTIFIED BY '{password}'")
        run(f"GRANT SELECT, UPDATE, TRIGGER ON {table} TO '{user}'@'%%'")
        run(f"GRANT REPLICATION CLIENT, REPLICATION SLAVE ON *.* TO '{user}'@'%%'")
        name = user
    elif db.engine == "mssql":
        db.adapter.commit()
        db.adapter.conn.autocommit(True)
        run(f"IF USER_ID('{user}') IS NOT NULL DROP USER {user}")
        run(f"IF SUSER_ID('{user}') IS NOT NULL DROP LOGIN {user}")
        run(f"CREATE LOGIN {user} WITH PASSWORD = '{password}'")
        run(f"CREATE USER {user} FOR LOGIN {user} WITH DEFAULT_SCHEMA = dbo")
        run(f"GRANT SELECT, UPDATE ON {table} TO {user}")
        run(f"GRANT VIEW DEFINITION TO {user}")
        db.adapter.conn.autocommit(False)
        name = user
    else:
        with oracle_sys(db) as sys_adapter:
            if sys_adapter.query(f"SELECT COUNT(*) FROM all_users WHERE username = '{user.upper()}'")[0][0]:
                sys_adapter.execute(f"DROP USER {user} CASCADE")
            sys_adapter.execute(f'CREATE USER {user} IDENTIFIED BY "{password}"')
            sys_adapter.execute(f"GRANT CREATE SESSION, SELECT_CATALOG_ROLE TO {user}")
        run(f"GRANT SELECT, UPDATE ON {table} TO {user}")
        name = user
    db.adapter.commit()
    return ConnectionConfig(db.engine, db.config.host, db.config.port, db.config.database, name, password)


def oracle_sys(db):
    return create_adapter(ConnectionConfig(
        "oracle", db.config.host, db.config.port, db.config.database, "sys", db.config.password, sysdba=True
    ))


def build(db):
    db.create(
        "dbm_t_priv", [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:100")],
        [(i, f"u{i}@corp.az") for i in range(ROWS)],
    )
    return MaskPlan([TablePlan(db.schema, db.n("dbm_t_priv"), [MaskRule(db.n("email"), "email")])])


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    yield database
    database.adapter.close()


def assert_all_masked(db):
    rows = db.fetch("dbm_t_priv", ["email"], ["id"])
    assert len(rows) == ROWS and all(r[0].endswith("@example.com") for r in rows)


def test_normal_user_can_scan_and_mask(db):
    plan = build(db)
    config = make_limited_user(db, "Lp9!" + secrets.token_hex(10))
    with create_adapter(config) as adapter:
        info = adapter.server_info()
        assert not info.is_superuser
        found = scan(adapter, [db.schema]).findings
    assert [f.category for f in found if f.table == db.n("dbm_t_priv")] == ["email"]
    result = ApprovedRunner(config, plan, options(batch_size=400)).run()
    assert result.ok, result.tables[0].error
    assert any("local file" in i.message for i in result.issues)
    assert_all_masked(db)


def test_oracle_sysdba(db):
    if db.engine != "oracle":
        pytest.skip("Oracle only")
    plan = build(db)
    with oracle_sys(db) as adapter:
        info = adapter.server_info()
        assert info.privilege_label == "SYSDBA" and info.is_superuser
        found = scan(adapter, [db.schema]).findings
        assert not adapter.list_tables(["SYS"])  # Oracle maintained schemas are never offered
    assert any(f.category == "email" for f in found)
    config = ConnectionConfig(
        "oracle", db.config.host, db.config.port, db.config.database, "sys", db.config.password, sysdba=True
    )
    result = ApprovedRunner(config, plan, options()).run()
    assert result.ok, result.tables[0].error
    assert_all_masked(db)
