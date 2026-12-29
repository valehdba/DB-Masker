"""Metadata behind the connection page and the database explorer, on real databases."""

import pytest
from support import approve_target
from test_integration import ENGINES, Db

from dbmasker.db.diagnose import FAILED, PASS, diagnose
from dbmasker.detect.scanner import merge, scan
from dbmasker.engine import targets
from dbmasker.engine.history import entries, record_scan


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    database.create("dbm_t_view", [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:80"), ("qty", "int")],
                    [(i, f"u{i}@corp.az", i) for i in range(50)])
    database.adapter.execute(f"CREATE INDEX dbm_t_ix ON {database.t('dbm_t_view')} ({database.q('email')})")
    database.adapter.execute(f"CREATE VIEW {database.t('dbm_t_v')} AS SELECT * FROM {database.t('dbm_t_view')}")
    database.adapter.commit()
    yield database
    database.adapter.rollback()
    database.adapter.execute(f"DROP VIEW {database.t('dbm_t_v')}")
    database.drop("dbm_t_view")
    database.adapter.close()


def test_objects_of_a_table(db):
    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n("dbm_t_view"))
    objects = db.adapter.table_objects(table)
    text = " ".join(objects["indexes"]).lower()
    assert "dbm_t_ix: email" in text and "(unique): id" in text
    assert (db.schema, db.n("dbm_t_v"), "view") in db.adapter.views([db.schema])
    facts = db.adapter.table_facts([db.schema])
    assert (db.schema, table.name) in facts
    assert db.adapter.update_rights([table]) == (1, 0)
    assert db.adapter.server_facts()["character set"]


def test_diagnosis_reports_each_step_and_never_guesses_the_environment(db):
    found = diagnose(db.config)
    steps = {s.name: s.status for s in found.steps}
    assert found.ok and FAILED not in steps.values(), found.steps
    assert steps["Network connectivity"] == steps["Database version"] == steps["Metadata permissions"] == PASS
    assert steps["Environment verification"] == "UNKNOWN" and found.environment == "UNKNOWN"
    approve_target(db.adapter)
    assert diagnose(db.config).environment == "TEST"
    targets.revoke("test")
    targets.register_production(db.adapter.identity(), "live", "pytest")
    assert diagnose(db.config).environment == "PRODUCTION"
    with pytest.raises(targets.TargetError, match="PRODUCTION"):
        targets.match_target(db.adapter.identity())
    wrong = type(db.config)(**{**db.config.__dict__, "password": "wrong-Secret-9"})
    text = str(diagnose(wrong).steps)
    assert FAILED in text and "wrong-Secret-9" not in text


def test_scope_history_and_retry(db):
    name = f"{db.schema}.{db.n('dbm_t_view')}"
    result = scan(db.adapter, [db.schema], tables=[name])
    assert [t.table for t in result.manifest.tables] == [db.n("dbm_t_view")]
    assert result.manifest.only_tables == [name]
    again = merge(result, scan(db.adapter, [db.schema], tables=[name]))
    assert len(again.manifest.tables) == 1 and len(again.findings) == len(result.findings) == 1
    record_scan(again, "test", 1.0)
    saved = entries("scan")[0]
    assert saved["by_category"] == {"email": 1} and saved["tables"] == 1 and "corp.az" not in str(saved)
    text_only = scan(db.adapter, [db.schema], tables=[name], kinds=["string"])
    assert {c.name.lower(): c.status for c in text_only.manifest.tables[0].columns}["qty"] == "not scanned"
