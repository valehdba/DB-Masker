"""Safety requirements proven on real, disposable databases. All data is synthetic."""

import json
import threading
from contextlib import contextmanager

import pytest
from support import ApprovedRunner, approve_target, ready_plan
from test_integration import ENGINES, Db, options
from test_privileges import make_limited_user, oracle_sys

from dbmasker.appdirs import data_dir
from dbmasker.db import create_adapter
from dbmasker.db.base import Adapter
from dbmasker.db.checks import BLOCK, PASS, UNKNOWN
from dbmasker.detect.scanner import scan
from dbmasker.engine import mapping
from dbmasker.engine import runner as runner_module
from dbmasker.engine.runner import JobRunner, PreflightError
from dbmasker.engine.split import claim_name
from dbmasker.engine.state import JobState
from dbmasker.masking.methods import Masker
from dbmasker.models import Column, MaskPlan, MaskRule, TablePlan
from dbmasker.report import export_job

ROWS = 2500
NAME = "dbm_t_safe"
SENTINEL = "zq7sentinel"


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    database.create(NAME, [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:120"), ("code", "str:20")],
                    [(i, f"{SENTINEL}{i}@corp.az", f"C{i}") for i in range(ROWS)])
    yield database
    database.adapter.rollback()
    for job in JobState.unfinished():
        database.adapter.ensure_checkpoint_table()
        database.adapter.delete_checkpoints(job.job_id)
    database.adapter.rollback()
    for name in (NAME, "dbm_t_side", "dbm_t_comp"):
        database.drop(name)
    database.adapter.close()


def plan_of(db, column="email", method="email", category="email", name=NAME, **params):
    return MaskPlan([TablePlan(db.schema, db.n(name), [MaskRule(db.n(column), method, params, category)])])


def emails(db):
    return dict(db.fetch(NAME, ["id", "email"], ["id"]))


def run_ddl(db, *statements):
    for sql in statements:
        db.adapter.execute(sql)
    db.adapter.commit()


@contextmanager
def oracle_feature():
    """Some editions lack a feature. Only the server's own answer (ORA-00439) skips a test."""
    try:
        yield
    except Exception as exc:
        if "ORA-00439" not in str(exc):
            raise
        pytest.skip(str(exc).split("\n")[0])


def refused(db, plan, code, match, **kw):
    """The target is approved, but nobody has accepted any finding on it."""
    before = emails(db)
    approve_target(db.adapter)
    with pytest.raises(PreflightError, match=match) as caught:
        JobRunner(db.config, ready_plan(db.adapter, plan), options(**kw)).run()
    assert caught.value.exit_code == code, str(caught.value)
    assert emails(db) == before and not JobState.unfinished()


def make_trigger(db):
    t, side = db.t(NAME), db.t("dbm_t_side")
    db.create("dbm_t_side", [("email", "str:120")], [("x",)])
    if db.engine == "postgresql":
        run_ddl(db, f"CREATE OR REPLACE FUNCTION dbm_t_copy() RETURNS trigger LANGUAGE plpgsql AS "
                    f"'BEGIN INSERT INTO {side} VALUES (OLD.email); RETURN NEW; END'",
                f"CREATE TRIGGER dbm_t_trg AFTER UPDATE ON {t} FOR EACH ROW EXECUTE FUNCTION dbm_t_copy()")
    elif db.engine == "mysql":
        run_ddl(db, f"CREATE TRIGGER dbm_t_trg AFTER UPDATE ON {t} FOR EACH ROW INSERT INTO {side} VALUES (OLD.email)")
    elif db.engine == "mssql":
        run_ddl(db, f"CREATE TRIGGER dbo.dbm_t_trg ON {t} AFTER UPDATE AS INSERT INTO {side} SELECT email FROM deleted")
    else:
        run_ddl(db, f"CREATE OR REPLACE TRIGGER dbm_t_trg AFTER UPDATE ON {t} FOR EACH ROW "
                    f"BEGIN INSERT INTO {side} VALUES (:OLD.email); END;")


def test_enabled_trigger_blocks_before_any_write(db):
    make_trigger(db)
    refused(db, plan_of(db), 6, "triggers")
    assert len(db.fetch("dbm_t_side", ["email"], ["email"])) == 1


def test_ordinary_table_passes_every_check(db):
    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n(NAME))
    checks = db.adapter.capabilities([(table, [db.n("email")])])
    assert checks and not [c for c in checks if c.status == BLOCK]
    assert all(c.acknowledgeable for c in checks if c.status == UNKNOWN), checks
    assert sum(c.status == PASS and c.table == table.full_name for c in checks) >= 3


def test_engine_specific_block(db):
    t = db.t(NAME)
    if db.engine == "postgresql":
        run_ddl(db, f"CREATE MATERIALIZED VIEW dbm_t_mv AS SELECT email FROM {t}")
        try:
            refused(db, plan_of(db), 6, "materialized")
        finally:
            db.adapter.rollback()
            run_ddl(db, "DROP MATERIALIZED VIEW dbm_t_mv")
    elif db.engine == "mysql":
        run_ddl(db, f"ALTER TABLE {t} ENGINE = MyISAM")
        refused(db, plan_of(db), 6, "storage_engine.*MyISAM")
    elif db.engine == "mssql":
        run_ddl(db, f"ALTER TABLE {t} ADD vf datetime2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL "
                    "DEFAULT SYSUTCDATETIME(), vt datetime2 GENERATED ALWAYS AS ROW END HIDDEN NOT NULL DEFAULT "
                    "CONVERT(datetime2, '9999-12-31 23:59:59.9999999'), PERIOD FOR SYSTEM_TIME (vf, vt)",
                f"ALTER TABLE {t} SET (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.dbm_t_hist))")
        try:
            refused(db, plan_of(db), 6, "temporal")
        finally:
            db.adapter.rollback()
            run_ddl(db, f"ALTER TABLE {t} SET (SYSTEM_VERSIONING = OFF)", "DROP TABLE dbo.dbm_t_hist")
    else:
        with oracle_sys(db) as admin:
            owner = db.schema
            admin.execute(f"CREATE OR REPLACE FUNCTION {owner}.dbm_t_pol(s VARCHAR2, o VARCHAR2) RETURN VARCHAR2 "
                          "IS BEGIN RETURN 'id < 10'; END;")
            with oracle_feature():
                admin.execute(f"BEGIN DBMS_RLS.ADD_POLICY('{owner}', '{db.n(NAME)}', 'DBM_T_P', '{owner}', "
                              "'DBM_T_POL'); END;")
            try:
                found = scan(db.adapter, [owner]).manifest
                entry = next(x for x in found.tables if x.table == db.n(NAME))
                assert entry.status == "rows hidden", entry  # ten visible rows are not the table
                with pytest.raises(PreflightError, match="row_visibility") as caught:
                    ApprovedRunner(db.config, plan_of(db), options()).run()
                assert caught.value.exit_code == 6
            finally:
                db.adapter.rollback()
                admin.execute(f"BEGIN DBMS_RLS.DROP_POLICY('{owner}', '{db.n(NAME)}', 'DBM_T_P'); END;")
                admin.execute(f"DROP FUNCTION {owner}.dbm_t_pol")
        assert all(SENTINEL in e for e in emails(db).values())


def test_row_filters_and_read_masks_are_seen_by_the_real_account(db):
    if db.engine not in ("postgresql", "mssql"):
        pytest.skip("covered by the engine specific case")
    db.create("dbm_t_priv", [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:100")],
              [(i, f"u{i}@corp.az") for i in range(50)])
    config = make_limited_user(db, "Lp9!" + "k" * 12 + "7")
    t = db.t("dbm_t_priv")
    if db.engine == "postgresql":
        run_ddl(db, f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
                f"CREATE POLICY few ON {t} USING (id < 10)")
    else:
        run_ddl(db, f"ALTER TABLE {t} ALTER COLUMN email ADD MASKED WITH (FUNCTION = 'email()')")
    try:
        with create_adapter(config) as low:
            manifest = scan(low, [db.schema]).manifest
            entry = next(x for x in manifest.tables if x.table == "dbm_t_priv")
        assert entry.status == "rows hidden", entry
    finally:
        db.adapter.rollback()
        db.drop("dbm_t_priv")


def test_missing_catalog_rights_are_unknown_not_fine(db):
    """The least a user needs to read and update one table is not enough to prove that writing is safe."""
    db.create("dbm_t_priv", [("id", "int NOT NULL PRIMARY KEY"), ("email", "str:100")], [(1, "u@corp.az")])
    config = make_limited_user(db, "Lp9!" + "k" * 12 + "8")
    user, t = config.user, db.t("dbm_t_priv")
    try:
        if db.engine == "mysql":
            run_ddl(db, f"REVOKE REPLICATION CLIENT, REPLICATION SLAVE ON *.* FROM '{user}'@'%%'",
                    f"REVOKE TRIGGER ON {t} FROM '{user}'@'%%'")
        elif db.engine == "mssql":
            run_ddl(db, f"REVOKE VIEW DEFINITION FROM {user}")
        elif db.engine == "oracle":
            with oracle_sys(db) as admin:
                admin.execute(f"REVOKE SELECT_CATALOG_ROLE FROM {user}")
        with create_adapter(config) as low:
            identity = low.identity()
            low.rollback()
            tables = [x for x in low.list_tables([db.schema]) if x.name == db.n("dbm_t_priv")]
            checks = low.capabilities([(x, [db.n("email")]) for x in tables])
            if db.engine == "postgresql":  # its catalogs are readable: other tables are reported as denied
                assert (db.schema, NAME) in low.denied_tables([db.schema])
            else:
                assert identity.unknown or [c for c in checks if c.status == UNKNOWN and not c.acknowledgeable]
    finally:
        db.adapter.rollback()
        db.drop("dbm_t_priv")


# -- targets ------------------------------------------------------------------------

def test_rerouted_reconnect_stops_the_job(db, monkeypatch):
    """The second connection answers with another identity: nothing more is written."""
    plan, real, seen = plan_of(db), type(db.adapter).identity, []

    def identity(self):
        found = real(self)
        seen.append(1)
        if armed.is_set():
            found.fields = {**found.fields, "database": "elsewhere"}
        return found

    armed = threading.Event()
    runner = ApprovedRunner(db.config, plan, options(batch_size=200, workers=1))
    monkeypatch.setattr(type(db.adapter), "identity", identity)
    original = runner_module.JobRunner._commit

    def commit_once(self, adapter, name, checkpoint, pending):
        original(self, adapter, name, checkpoint, pending)
        if not armed.is_set():
            armed.set()
            raise ConnectionResetError("lost")

    monkeypatch.setattr(runner_module.JobRunner, "_commit", commit_once)
    monkeypatch.setattr(type(db.adapter), "is_transient", lambda self, exc: isinstance(exc, OSError))
    result = runner.run()
    assert result.tables[0].status == "failed" and "another database" in result.tables[0].error
    assert sum(SENTINEL in e for e in emails(db).values()) >= ROWS - 200 and result.exit_code == 1


def test_claim_of_another_computer_blocks(db):
    db.adapter.ensure_checkpoint_table()
    db.adapter.save_checkpoint("other-job", claim_name(f"{db.schema}.{db.n(NAME)}"), '{"rows": 0, "done": false}')
    db.adapter.commit()
    try:
        with pytest.raises(PreflightError, match="other-job"):
            ApprovedRunner(db.config, plan_of(db), options()).run()
        assert all(SENTINEL in e for e in emails(db).values())
    finally:
        db.adapter.rollback()
        db.adapter.delete_checkpoints("other-job")


def crash_after_first_commit(monkeypatch):
    original = runner_module.JobRunner._commit

    def crash(self, adapter, name, checkpoint, pending):
        original(self, adapter, name, checkpoint, pending)
        raise ValueError(f"crash {SENTINEL}")

    monkeypatch.setattr(runner_module.JobRunner, "_commit", crash)


def test_resume_refuses_a_changed_schema(db):
    with pytest.MonkeyPatch.context() as patch:
        crash_after_first_commit(patch)
        first = ApprovedRunner(db.config, plan_of(db), options(batch_size=300, workers=1)).run()
    job = JobState.load(first.job_id)
    add = "ADD (extra VARCHAR2(5))" if db.engine == "oracle" else "ADD extra VARCHAR(5)"
    run_ddl(db, f"ALTER TABLE {db.t(NAME)} {add}")
    before = emails(db)
    with pytest.raises(PreflightError, match="columns changed") as caught:
        ApprovedRunner(db.config, MaskPlan.from_dict(job.plan), options(), resume=job).run()
    assert caught.value.exit_code == 5 and emails(db) == before


# -- unique keys --------------------------------------------------------------------

def composite(db, rows):
    db.create("dbm_t_comp", [("id", "int NOT NULL PRIMARY KEY"), ("grp", "int NOT NULL"), ("code", "str:40")], rows,
              f"CONSTRAINT dbm_t_uq UNIQUE ({db.q('grp')}, {db.q('code')})")


def test_composite_keys_collide_before_dml_or_not_at_all(db):
    composite(db, [(i, i // 10, f"K{i}") for i in range(500)])
    before = db.fetch("dbm_t_comp", ["id", "code"], ["id"])
    with pytest.raises(PreflightError, match="(?i)dbm_t_uq.*violating"):
        ApprovedRunner(db.config, plan_of(db, "code", "fixed", "", "dbm_t_comp", value="same"), options()).run()
    assert db.fetch("dbm_t_comp", ["id", "code"], ["id"]) == before
    result = ApprovedRunner(db.config, plan_of(db, "code", "hash", "", "dbm_t_comp"), options()).run()
    assert result.ok, ([t.error for t in result.tables], result.checks)
    after = db.fetch("dbm_t_comp", ["id", "code"], ["id"])
    assert len({c for _, c in after}) == 500 and not {c for _, c in after} & {c for _, c in before}


def test_unique_indexes_on_expressions_block(db):
    t, code = db.t(NAME), db.q("code")
    sql = {
        "postgresql": f"CREATE UNIQUE INDEX dbm_t_ux ON {t} (lower({code}))",
        "mysql": f"CREATE UNIQUE INDEX dbm_t_ux ON {t} ({code}(8))",
        "mssql": f"CREATE UNIQUE INDEX dbm_t_ux ON {t} ({code}) WHERE id > 5",
        "oracle": f"CREATE UNIQUE INDEX dbm_t_ux ON {t} (UPPER({code}))",
    }[db.engine]
    run_ddl(db, sql)
    refused(db, plan_of(db, "code", "hash", "", length=20), 1, "(?i)dbm_t_ux")


# -- verification -------------------------------------------------------------------

def test_strict_verification_certifies_a_clean_copy(db, tmp_path):
    result = ApprovedRunner(db.config, plan_of(db), options(strict_verify=True)).run()
    assert result.ok and result.exit_code == 0, result.checks
    assert result.verification == "strict"
    assert [c.status for c in result.checks if c.name == "every row as expected"] == ["pass"]
    assert result.release.ready, result.release.reasons
    export_job(result, tmp_path / "r.json")
    export_job(result, tmp_path / "r.html")
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["release"]["ready"] and data["context"]["target"] == "test" and data["exit_code"] == 0
    assert "Ready for release" in (tmp_path / "r.html").read_text()
    assert not list((data_dir() / "jobs").glob("*.evidence"))


@pytest.mark.parametrize("damage", ["unchanged row", "missing evidence", "extra row"])
def test_strict_verification_fails(db, damage):
    done = []

    def progress(p):
        if p.status == "verifying" and not done:
            done.append(1)
            if damage == "missing evidence":
                return
            with create_adapter(db.config) as other:
                if damage == "unchanged row":  # far behind the first 1,000 rows
                    other.execute(f"UPDATE {db.t(NAME)} SET {db.q('email')} = '{SENTINEL}2100@corp.az' "
                                  f"WHERE {db.q('id')} = 2100")
                else:
                    other.execute(f"INSERT INTO {db.t(NAME)} VALUES (9999, 'new@example.com', 'N')")
                other.commit()

    with pytest.MonkeyPatch.context() as patch:
        if damage == "missing evidence":
            patch.setattr(runner_module.EvidenceFile, "load", lambda self, secret: None)
        result = ApprovedRunner(db.config, plan_of(db), options(strict_verify=True), progress=progress).run()
    assert result.exit_code == 4 and not result.release.ready and not result.verified, result.checks


def test_disabled_verification_is_unverified(db):
    result = ApprovedRunner(db.config, plan_of(db), options(verify=False)).run()
    assert result.exit_code == 0 and result.verification == "not run" and not result.checks
    assert not result.release.ready and "unverified" in " ".join(result.release.reasons)


def test_evidence_survives_an_interruption(db):
    with pytest.MonkeyPatch.context() as patch:
        crash_after_first_commit(patch)
        first = ApprovedRunner(db.config, plan_of(db), options(batch_size=300, workers=1, strict_verify=True)).run()
    assert not first.release.ready and first.exit_code == 1
    job = JobState.load(first.job_id)
    saved = job.evidence_path.read_bytes()
    second = ApprovedRunner(db.config, MaskPlan.from_dict(job.plan), options(strict_verify=True), resume=job).run()
    assert second.exit_code == 0 and second.verified, second.checks
    assert SENTINEL.encode() not in saved


# -- secrets ------------------------------------------------------------------------

def test_no_value_reaches_state_logs_or_reports(db, tmp_path, capsys):
    from dbmasker.logging_setup import setup_logging

    setup_logging()
    preview = ApprovedRunner(db.config, plan_of(db, "code", "redact", ""), options(dry_run=True)).run()
    with pytest.MonkeyPatch.context() as patch:
        crash_after_first_commit(patch)
        plan = plan_of(db, "code", "hash", "", length=20)
        plan.tables[0].rules.append(MaskRule(db.n("email"), "email", {}, "email"))
        failed = ApprovedRunner(db.config, plan, options(batch_size=300, workers=1)).run()
    assert failed.tables[0].status == "failed"
    for name in ("a.json", "a.html"):
        export_job(failed, tmp_path / name)
    print(failed, preview)
    job = JobState.load(failed.job_id)
    key = job.read_secret().hex()
    texts = [p.read_bytes().decode("utf-8", "replace") for root in (data_dir(), tmp_path)
             for p in root.rglob("*") if p.is_file()]
    for text in [*texts, *capsys.readouterr()]:
        assert SENTINEL not in text and key not in text and db.config.password not in text


# -- shared mapping -----------------------------------------------------------------

def test_shared_mapping_gives_the_same_tokens_on_every_engine(db, tmp_path, monkeypatch):
    monkeypatch.setenv("MAP_KEY", "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    db.create("dbm_t_comp", [("id", "int NOT NULL PRIMARY KEY"), ("msisdn", "str:20"), ("memo", "str:200")],
              [(i, n, json.dumps({"tel": n, "note": f"call {n} now"})) for i, n in enumerate(
                  ["+994500000001", "994500000001", "0500000001", "+994 50 000 00 01"])])
    phone = {"other": "fail"}
    plan = MaskPlan([TablePlan(db.schema, db.n("dbm_t_comp"), [
        MaskRule(db.n("msisdn"), "msisdn", phone, "phone"),
        MaskRule(db.n("memo"), "document", {"canonical": True, "fields": [
            {"path": "/tel", "method": "msisdn", "category": "phone", "params": phone}]}, "document")])])
    path = tmp_path / "map.json"
    profile = mapping.create(path, "refresh", "2026q4", 1, "env:MAP_KEY", plan)
    result = ApprovedRunner(db.config, plan, options(mapping_profile=str(path), strict_verify=True)).run()
    assert result.ok, ([t.error for t in result.tables], result.checks)
    expected = Masker(plan.tables[0].rules[0], Column("m", "text", "string"), mapping.derive(profile),
                      profile.contract())("+994500000001")[-9:]
    for _, number, memo in db.fetch("dbm_t_comp", ["id", "msisdn", "memo"], ["id"]):
        assert number.replace(" ", "")[-9:] == expected
        assert json.loads(memo)["tel"].replace(" ", "")[-9:] == expected
        assert expected in memo.replace(" ", "")
        assert "500000001" not in memo.replace(" ", "")


# -- sampling -----------------------------------------------------------------------

def test_sampling_reaches_the_newest_rows(db):
    db.create("dbm_t_comp", [("id", "int NOT NULL PRIMARY KEY"), ("x", "str:60")],
              [(i, None if i < 2900 else f"u{i}@corp.az") for i in range(3000)])
    quick = scan(db.adapter, [db.schema], 100, mode="quick")
    spread = scan(db.adapter, [db.schema], 100)
    found = {m: [f.category for f in r.findings if f.table == db.n("dbm_t_comp")] for m, r in
             (("quick", quick), ("spread", spread))}
    assert found == {"quick": [], "spread": ["email"]}
    entry = next(t for t in spread.manifest.tables if t.table == db.n("dbm_t_comp"))
    assert "key regions" in entry.method and next(
        t for t in quick.manifest.tables if t.table == db.n("dbm_t_comp")).columns[1].status == "all NULL"


def test_every_partition_is_sampled(db):
    t = db.t("dbm_t_comp")
    db.drop("dbm_t_comp")
    if db.engine == "mssql":
        pytest.skip("SQL Server is sampled by key ranges")
    if db.engine == "postgresql":
        run_ddl(db, f"CREATE TABLE {t} (id int NOT NULL, x varchar(60)) PARTITION BY RANGE (id)",
                *[f"CREATE TABLE dbm_t_comp_{n} PARTITION OF {t} FOR VALUES FROM ({n * 100}) TO ({n * 100 + 100})"
                  for n in range(5)])
    else:
        less = ", ".join(f"PARTITION p{n} VALUES LESS THAN ({n * 100 + 100})" for n in range(5))
        with oracle_feature():
            run_ddl(db, f"CREATE TABLE {t} (id INT NOT NULL, x VARCHAR(60)) PARTITION BY RANGE (id) ({less})")
    db.adapter.execute_many(f"INSERT INTO {t} (id, x) VALUES (\x00, \x00)",
                            [(i, "plain" if i < 400 else f"u{i}@corp.az") for i in range(500)])
    db.adapter.commit()
    result = scan(db.adapter, [db.schema], 50)
    entry = next(x for x in result.manifest.tables if x.table == db.n("dbm_t_comp"))
    assert "5 of 5 partitions" in entry.method
    values = [f for f in result.findings if f.table == db.n("dbm_t_comp")]
    deep = scan(db.adapter, [db.schema], 50, deep=[entry.schema + "." + entry.table])
    assert values or [f for f in deep.findings if f.table == db.n("dbm_t_comp")]


# -- constraint states ---------------------------------------------------------------

def test_original_constraint_states_survive(db):
    if db.engine == "mysql":
        pytest.skip("MySQL has one state")
    db.create("dbm_t_side", [("code", "str:40 NOT NULL PRIMARY KEY")], [(f"K{i}",) for i in range(50)])
    db.create("dbm_t_comp", [("id", "int NOT NULL PRIMARY KEY"), ("code", "str:40")],
              [(i, f"K{i}") for i in range(50)])
    child, parent = db.t("dbm_t_comp"), db.t("dbm_t_side")
    add = f"CONSTRAINT dbm_t_fk FOREIGN KEY ({db.q('code')}) REFERENCES {parent} ({db.q('code')})"
    run_ddl(db, {"postgresql": f"ALTER TABLE {child} ADD {add} NOT VALID",
                 "mssql": f"ALTER TABLE {child} WITH NOCHECK ADD {add}",
                 "oracle": f"ALTER TABLE {child} ADD {add} ENABLE NOVALIDATE"}[db.engine])

    def state():
        found = [db.adapter.constraint_state(k) for k in db.adapter.foreign_keys() if k.name.lower() == "dbm_t_fk"]
        db.adapter.rollback()
        return found

    before = state()
    result = ApprovedRunner(db.config, plan_of(db, "code", "hash", "", "dbm_t_side"),
                            options(mask_foreign_keys=True)).run()
    assert result.ok, (result.constraint_error, [t.error for t in result.tables], result.checks)
    assert state() == before and before
    db.drop("dbm_t_comp")


def test_direct_runner_calls_have_no_way_around(db):
    plan = plan_of(db)
    with pytest.raises(PreflightError) as caught:
        JobRunner(db.config, plan, options()).run()
    assert caught.value.exit_code == 6
    approve_target(db.adapter, plan)
    with pytest.raises(PreflightError) as caught:
        JobRunner(db.config, plan, options()).run()
    assert caught.value.exit_code == 5
    assert JobRunner(db.config, ready_plan(db.adapter, plan), options()).run().ok
    assert isinstance(db.adapter, Adapter)


def test_a_lost_connection_is_not_a_missing_right(db, monkeypatch):
    """Whichever query of the identity check loses the connection, the error can be retried."""
    kind = type(db.adapter)
    real, calls = kind.query, {"n": 0, "lose": 0}

    def query(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == calls["lose"]:
            self.conn.close()
        return real(self, *args, **kwargs)

    monkeypatch.setattr(kind, "query", query)
    db.adapter.identity()
    count = calls["n"]
    assert count
    for lose in range(1, count + 1):
        with create_adapter(db.config) as adapter:
            calls.update(n=0, lose=lose)
            with pytest.raises(Exception) as caught:
                adapter.identity()
            assert adapter.is_transient(caught.value), (lose, caught.value)
            calls["lose"] = 0
