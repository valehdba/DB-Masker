"""Foreign key masking, collision checks and verification against real databases."""

import json
from dataclasses import replace

import pytest
from support import ApprovedRunner
from test_integration import ENGINES, Boom, Db, options

from dbmasker.db.base import Adapter
from dbmasker.engine import runner as runner_module
from dbmasker.engine.runner import PreflightError
from dbmasker.engine.state import JobState
from dbmasker.models import MaskPlan, MaskRule, TablePlan
from dbmasker.report import export_job

PEOPLE = 1500
TABLES = ("dbm_t_payments", "dbm_t_accounts", "dbm_t_people")  # children first, for dropping


def fin(i):
    return f"AZ{i:07d}"


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    for name in TABLES:
        database.drop(name)
    database.create(
        "dbm_t_people", [("fin", "str:20 NOT NULL PRIMARY KEY"), ("note", "str:40")],
        [(fin(i), "x") for i in range(PEOPLE)],
    )
    database.create(
        "dbm_t_accounts",
        [("id", "int NOT NULL PRIMARY KEY"),
         ("owner_fin", "str:20" if database.engine == "mssql" else "str:30")],  # SQL Server: equal lengths
        [(i, None if i % 100 == 0 else fin(i % PEOPLE)) for i in range(3000)],
        f"CONSTRAINT dbm_t_fk_owner FOREIGN KEY ({database.q('owner_fin')}) "
        f"REFERENCES {database.t('dbm_t_people')} ({database.q('fin')})",
    )
    database.create(
        "dbm_t_payments",
        [("id", "int NOT NULL PRIMARY KEY"), ("payer", "str:20 NOT NULL")],
        [(i, fin(i % PEOPLE)) for i in range(2000)],
        f"CONSTRAINT dbm_t_fk_payer FOREIGN KEY ({database.q('payer')}) "
        f"REFERENCES {database.t('dbm_t_people')} ({database.q('fin')})",
    )
    yield database
    database.adapter.rollback()
    for job in JobState.unfinished():
        database.adapter.ensure_checkpoint_table()
        database.adapter.delete_checkpoints(job.job_id)
        job.delete()
    for name in TABLES:
        database.drop(name)
    database.adapter.close()


def plan_of(db, table, column, method="hash"):
    return MaskPlan([TablePlan(db.schema, db.n(table), [MaskRule(db.n(column), method, {})])])


def fk_options(**kw):
    return options(mask_foreign_keys=True, **kw)


def active_keys(db):
    keys = db.adapter.foreign_keys()
    return {
        k.name.lower() for k in keys
        if k.name.lower().startswith("dbm_t_fk") and db.adapter.constraint_active(k)
    }


def assert_consistent(db):
    people = {r[0] for r in db.fetch("dbm_t_people", ["fin"], ["fin"])}
    assert len(people) == PEOPLE and not any(p.startswith("AZ0") for p in people)
    accounts = db.fetch("dbm_t_accounts", ["id", "owner_fin"], ["id"])
    assert all(r[1] is None for r in accounts if r[0] % 100 == 0)
    assert all(r[1] in people for r in accounts if r[0] % 100 != 0)
    assert all(r[0] in people for r in db.fetch("dbm_t_payments", ["payer"], ["id"]))
    assert active_keys(db) == {"dbm_t_fk_owner", "dbm_t_fk_payer"}
    db.adapter.rollback()


def test_foreign_key_column_is_refused_without_the_option(db):
    with pytest.raises(PreflightError, match="foreign key"):
        ApprovedRunner(db.config, plan_of(db, "dbm_t_people", "fin"), options()).run()


@pytest.mark.parametrize("start", [("dbm_t_people", "fin"), ("dbm_t_accounts", "owner_fin")],
                         ids=["from-parent", "from-child"])
def test_linked_columns_are_masked_together(db, start, tmp_path):
    result = ApprovedRunner(db.config, plan_of(db, *start), fk_options()).run()
    assert result.ok, ([t.error for t in result.tables], result.checks, result.constraint_error)
    assert {t.table.split(".")[1].lower() for t in result.tables} == set(TABLES)
    assert_consistent(db)
    assert sum(c.name.startswith("reference") and c.status == "pass" for c in result.checks) == 2
    assert sum(c.name == "sampled originals" and c.status == "pass" for c in result.checks) == 3
    export_job(result, tmp_path / "r.html")
    assert "Verification (sampled): passed" in (tmp_path / "r.html").read_text()


@pytest.mark.parametrize("crash", ["before_first_batch", "after_commit"])
def test_resume_restores_the_constraints(db, monkeypatch, crash):
    def explode(*args, **kwargs):
        raise Boom("crash")

    with monkeypatch.context() as patch:
        if crash == "before_first_batch":
            patch.setattr(Adapter, "fetch_batch", explode)
            patch.setattr(type(db.adapter), "stream_row_ids", explode)
        else:
            original = runner_module.JobRunner._commit

            def commit_then_crash(self, adapter, name, checkpoint, pending):
                original(self, adapter, name, checkpoint, pending)
                raise Boom("crash")

            patch.setattr(runner_module.JobRunner, "_commit", commit_then_crash)
        first = ApprovedRunner(db.config, plan_of(db, "dbm_t_people", "fin"), fk_options(workers=1)).run()
    assert not first.ok
    job = JobState.load(first.job_id)
    assert job.constraints
    if db.engine != "mysql":  # MySQL only changes a session setting
        assert active_keys(db) == set()
        db.adapter.rollback()
        assert "dbm_t_fk_owner" in job.restore_script.read_text().lower()

    second = ApprovedRunner(db.config, MaskPlan.from_dict(job.plan), fk_options(), resume=job).run()
    assert second.ok, ([t.error for t in second.tables], second.checks, second.constraint_error)
    assert_consistent(db)


def test_restore_script_works_by_hand(db):
    keys = [k for k in db.adapter.foreign_keys() if k.name.lower().startswith("dbm_t_fk")]
    statements = [db.adapter.suspend_statement(k) for k in keys]
    db.adapter.rollback()
    if db.engine == "mysql":
        assert statements == [("", "")] * 2
        return
    for suspend, _ in statements:
        db.adapter.execute(suspend)
    db.adapter.commit()
    assert active_keys(db) == set()
    for _, restore in statements:
        db.adapter.execute(restore)
    db.adapter.commit()
    assert active_keys(db) == {"dbm_t_fk_owner", "dbm_t_fk_payer"}


def test_linked_columns_need_a_distinct_method(db):
    with pytest.raises(PreflightError, match="keeps values"):
        ApprovedRunner(db.config, plan_of(db, "dbm_t_people", "fin", "redact"), fk_options()).run()
    assert active_keys(db) == {"dbm_t_fk_owner", "dbm_t_fk_payer"}


def test_colliding_unique_values_are_refused_before_writing(db):
    """A dense key space: format preserving output lands on values other rows still hold."""
    db.create("dbm_t_dense", [("code", "str:4 NOT NULL PRIMARY KEY")], [(f"{i:04d}",) for i in range(3000)])
    try:
        before = db.fetch("dbm_t_dense", ["code"], ["code"])
        with pytest.raises(PreflightError, match="unique index .* violating"):
            ApprovedRunner(db.config, plan_of(db, "dbm_t_dense", "code", "format_preserving"), options()).run()
        assert db.fetch("dbm_t_dense", ["code"], ["code"]) == before
        assert not JobState.unfinished()
    finally:
        db.adapter.rollback()
        db.drop("dbm_t_dense")


def test_verification_reports_values_that_survived(db, monkeypatch):
    db.create("dbm_t_mail", [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:80")],
              [(i, f"person{i}@corp.az") for i in range(500)])
    try:
        real = runner_module.Masker.__call__
        monkeypatch.setattr(runner_module.Masker, "__call__",
                            lambda self, value: value if str(value).startswith("person1") else real(self, value))
        result = ApprovedRunner(db.config, plan_of(db, "dbm_t_mail", "email", "email"), options()).run()
        assert not result.verified and not result.ok
        assert [c.status for c in result.checks] == ["fail"]
        data = json.dumps([c.__dict__ for c in result.checks])
        assert "person1" not in data  # reports never carry values
        assert JobState.load(result.job_id).samples == {}
    finally:
        db.adapter.rollback()
        db.drop("dbm_t_mail")


DEEP = ("dbm_t_leaf", "dbm_t_mid", "dbm_t_root")


def test_chain_composite_and_self_references(db):
    """root <- mid <- leaf on a two column key, plus a self reference; key columns inside primary keys."""
    for name in DEEP:
        db.drop(name)
    q, t = db.q, db.t
    cascade = " ON UPDATE CASCADE" if db.engine != "oracle" else ""
    try:
        db.create(
            "dbm_t_root",
            [("region", "str:10 NOT NULL"), ("code", "str:20 NOT NULL"), ("boss", "str:20")],
            [("AZ", f"R{i:05d}", None) for i in range(300)],
            f"PRIMARY KEY ({q('region')}, {q('code')})",
        )
        db.adapter.execute(f"ALTER TABLE {t('dbm_t_root')} ADD CONSTRAINT dbm_t_root_code UNIQUE ({q('code')})")
        db.adapter.execute(f"UPDATE {t('dbm_t_root')} SET {q('boss')} = 'R00000'")
        db.adapter.execute(
            f"ALTER TABLE {t('dbm_t_root')} ADD CONSTRAINT dbm_t_fk_boss FOREIGN KEY ({q('boss')}) "
            f"REFERENCES {t('dbm_t_root')} ({q('code')})"
        )
        db.adapter.commit()
        db.create(
            "dbm_t_mid",
            [("region", "str:10 NOT NULL"), ("code", "str:20 NOT NULL"), ("seq", "int NOT NULL")],
            [("AZ", f"R{i % 300:05d}", i) for i in range(900)],
            f"PRIMARY KEY ({q('code')}, {q('seq')}), CONSTRAINT dbm_t_fk_mid FOREIGN KEY "
            f"({q('region')}, {q('code')}) REFERENCES {t('dbm_t_root')} ({q('region')}, {q('code')}){cascade}",
        )
        db.create(
            "dbm_t_leaf",
            [("id", "int NOT NULL PRIMARY KEY"), ("code", "str:20 NOT NULL"), ("seq", "int NOT NULL")],
            [(i, f"R{i % 300:05d}", i % 900) for i in range(900)],
            f"CONSTRAINT dbm_t_fk_leaf FOREIGN KEY ({q('code')}, {q('seq')}) "
            f"REFERENCES {t('dbm_t_mid')} ({q('code')}, {q('seq')})",
        )
        result = ApprovedRunner(db.config, plan_of(db, "dbm_t_leaf", "code"), fk_options()).run()
        assert result.ok, ([str(i) for i in result.issues], [t.error for t in result.tables],
                           result.checks, result.constraint_error)
        root = db.fetch("dbm_t_root", ["code", "boss"], ["code"])
        codes = {r[0] for r in root}
        assert len(codes) == 300 and not any(c.startswith("R0") for c in codes)
        assert len({r[1] for r in root}) == 1 and root[0][1] in codes
        for name in ("dbm_t_mid", "dbm_t_leaf"):
            assert all(r[0] in codes for r in db.fetch(name, ["code"], ["seq"]))
        assert sum(c.name.startswith("reference") and c.status == "pass" for c in result.checks) == 3
        keys = [k for k in db.adapter.foreign_keys() if k.name.lower() in ("dbm_t_fk_boss", "dbm_t_fk_mid",
                                                                              "dbm_t_fk_leaf")]
        assert len(keys) == 3 and all(db.adapter.constraint_active(k) for k in keys)
        db.adapter.rollback()
    finally:
        db.adapter.rollback()
        for name in DEEP:
            db.drop(name)


def test_numeric_keys_and_unvalidated_constraints_keep_their_state(db):
    if db.engine == "mysql":
        pytest.skip("MySQL has no unvalidated constraint state")
    q, t = db.q, db.t
    for name in ("dbm_t_child", "dbm_t_parent"):
        db.drop(name)
    try:
        db.create("dbm_t_parent", [("acct", "money NOT NULL PRIMARY KEY")], [(10**9 + i * 977,) for i in range(200)])
        db.create("dbm_t_child", [("id", "int NOT NULL PRIMARY KEY"), ("acct", "money")],
                  [(i, 10**9 + (i % 200) * 977) for i in range(400)])
        add = f"ALTER TABLE {t('dbm_t_child')}"
        fk = f"CONSTRAINT dbm_t_fk_acct FOREIGN KEY ({q('acct')}) REFERENCES {t('dbm_t_parent')} ({q('acct')})"
        db.adapter.execute({
            "postgresql": f"{add} ADD {fk} NOT VALID",
            "oracle": f"{add} ADD {fk} ENABLE NOVALIDATE",
            "mssql": f"{add} WITH NOCHECK ADD {fk}",
        }[db.engine])
        db.adapter.commit()

        def state():
            sql = {
                "postgresql": "SELECT convalidated FROM pg_constraint WHERE conname = 'dbm_t_fk_acct'",
                "oracle": "SELECT validated FROM user_constraints WHERE constraint_name = 'DBM_T_FK_ACCT'",
                "mssql": "SELECT is_not_trusted, is_disabled FROM sys.foreign_keys WHERE name = 'dbm_t_fk_acct'",
            }[db.engine]
            rows = db.adapter.query(sql)
            db.adapter.rollback()
            return rows

        before = state()
        plan = plan_of(db, "dbm_t_parent", "acct", "format_preserving")
        result = ApprovedRunner(db.config, plan, fk_options()).run()
        assert result.ok, ([str(i) for i in result.issues], [t.error for t in result.tables], result.checks)
        assert state() == before
        parents = {r[0] for r in db.fetch("dbm_t_parent", ["acct"], ["acct"])}
        assert all(r[0] in parents for r in db.fetch("dbm_t_child", ["acct"], ["id"]))
    finally:
        db.adapter.rollback()
        for name in ("dbm_t_child", "dbm_t_parent"):
            db.drop(name)


def test_suspend_without_ownership_changes_nothing(db):
    if db.engine != "postgresql":
        pytest.skip("PostgreSQL is enough to cover the failure path")
    run = db.adapter.execute
    if not db.adapter.query("SELECT 1 FROM pg_roles WHERE rolname = 'dbm_t_writer'"):
        run("CREATE ROLE dbm_t_writer LOGIN")
    password = db.config.password.replace("'", "''")
    run(f"ALTER ROLE dbm_t_writer PASSWORD '{password}'")
    run(f"GRANT USAGE, CREATE ON SCHEMA {db.schema} TO dbm_t_writer")
    for name in TABLES:
        run(f"GRANT SELECT, UPDATE ON {db.t(name)} TO dbm_t_writer")
    db.adapter.commit()
    try:
        config = replace(db.config, user="dbm_t_writer")
        with pytest.raises(PreflightError, match="could not suspend"):
            ApprovedRunner(config, plan_of(db, "dbm_t_people", "fin"), fk_options()).run()
        assert active_keys(db) == {"dbm_t_fk_owner", "dbm_t_fk_payer"}
        assert db.fetch("dbm_t_payments", ["payer"], ["id"])[0][0] == fin(0)
        assert not JobState.unfinished()
    finally:
        db.adapter.rollback()
        run("DROP OWNED BY dbm_t_writer CASCADE")
        run("DROP ROLE dbm_t_writer")
        db.adapter.commit()
