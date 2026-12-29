"""Warnings about places that keep real values."""

import pytest
from test_integration import ENGINES, Db, options

from dbmasker.engine.copies import _looks_like_copy, find_copies
from dbmasker.engine.runner import JobRunner
from dbmasker.models import MaskPlan, MaskRule, TablePlan


@pytest.mark.parametrize("name", ["customers_bak", "CUSTOMERS_2024_OLD", "audit_customers",
                                  "customers_history"])
def test_copy_names(name):
    assert _looks_like_copy(name, "customers")


@pytest.mark.parametrize("name", ["customers", "customer_orders", "customers_addresses", "orders_bak"])
def test_other_names(name):
    assert not _looks_like_copy(name, "customers")


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)

    def cleanup():
        database.adapter.rollback()
        if database.engine in ("postgresql", "oracle"):
            try:
                database.adapter.execute(f"DROP MATERIALIZED VIEW {database.t('dbm_t_src_mv')}")
                database.adapter.commit()
            except Exception:
                database.adapter.rollback()
        if database.engine == "postgresql":
            database.adapter.execute("DROP PUBLICATION IF EXISTS dbm_t_pub")
            database.adapter.commit()
        for name in ("dbm_t_src", "dbm_t_src_bak"):
            database.drop(name)

    cleanup()
    rows = [(i, f"person{i % 50}@corp.az") for i in range(2000)]
    for name in ("dbm_t_src", "dbm_t_src_bak"):
        database.create(name, [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:80")], rows)
    yield database
    cleanup()
    database.adapter.close()


def test_copies_are_reported_and_left_alone(db):
    run = db.adapter.execute
    source = db.t("dbm_t_src")
    if db.engine in ("postgresql", "oracle"):
        run(f"CREATE MATERIALIZED VIEW {db.t('dbm_t_src_mv')} AS SELECT * FROM {source}")
    if db.engine == "postgresql":
        run(f"CREATE PUBLICATION dbm_t_pub FOR TABLE {source}")
        run(f"ANALYZE {source}")
    if db.engine == "oracle":
        run(f"BEGIN DBMS_STATS.GATHER_TABLE_STATS('{db.schema}', 'DBM_T_SRC'); END;")
    if db.engine == "mssql":
        run(f"CREATE STATISTICS dbm_t_st ON {source} ({db.q('email')}) WITH FULLSCAN")
    if db.engine == "mysql":
        db.adapter.query(f"ANALYZE TABLE {source} UPDATE HISTOGRAM ON {db.q('email')}")
    db.adapter.commit()
    plan = MaskPlan([TablePlan(db.schema, db.n("dbm_t_src"), [MaskRule(db.n("email"), "email", {})])])

    text = " | ".join(message for _, message in find_copies(db.adapter, plan)).lower()
    assert "dbm_t_src_bak looks like a copy" in text
    expected = {
        "postgresql": ["materialized view", "published by", "statistics"],
        "oracle": ["materialized view", "statistics"],
        "mssql": ["statistics"],
        "mysql": ["binary log", "histograms"],
    }[db.engine]
    assert all(word in text for word in expected), text
    assert "person1@" not in text  # warnings never carry values

    result = JobRunner(db.config, plan, options(dry_run=True)).run()
    assert result.ok and any("looks like a copy" in i.message for i in result.issues)
    assert db.fetch("dbm_t_src_bak", ["email"], ["id"])[1][0] == "person1@corp.az"
