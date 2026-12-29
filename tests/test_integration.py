"""Real database tests. Enable an engine with DBMASKER_TEST_<ENGINE>=host:port:database:user
and DBMASKER_TEST_PASSWORD. The objects created are prefixed ``dbm_t_`` and recreated each run."""

import datetime as dt
import os
from decimal import Decimal

import pytest
from support import ApprovedRunner

from dbmasker.db import create_adapter
from dbmasker.db.base import TEMP_KEY_COLUMN, Adapter
from dbmasker.detect import validators as v
from dbmasker.detect.scanner import scan
from dbmasker.engine import runner as runner_module
from dbmasker.engine.preflight import preflight
from dbmasker.engine.runner import PreflightError
from dbmasker.engine.state import JobState
from dbmasker.masking.methods import suggest_rule
from dbmasker.models import ConnectionConfig, JobOptions, MaskPlan, MaskRule, TablePlan

ROWS = 5000
ENGINES = ["postgresql", "mysql", "mssql", "oracle"]


def make_config(engine):
    spec = os.environ.get(f"DBMASKER_TEST_{engine.upper()}")
    if not spec:
        pytest.skip(f"DBMASKER_TEST_{engine.upper()} not set")
    host, port, database, user = spec.split(":")
    return ConnectionConfig(engine, host, int(port), database, user, os.environ["DBMASKER_TEST_PASSWORD"])


class Db:
    def __init__(self, engine):
        self.engine = engine
        self.config = make_config(engine)
        self.adapter = create_adapter(self.config)
        self.adapter.connect()
        self.schema = self.adapter.default_schema()

    def n(self, name):  # identifiers as the server folds them
        return self.adapter.fold(name)

    def t(self, name):
        return self.adapter.qualified(self.schema, self.n(name))

    def q(self, name):
        return self.adapter.quote(self.n(name))

    def drop(self, name):
        if self.adapter.table_exists(self.schema, self.n(name)):
            self.adapter.execute(f"DROP TABLE {self.t(name)}")
            self.adapter.commit()

    def create(self, name, columns, rows, constraint=""):
        types = {
            "oracle": {"int": "NUMBER(10)", "str": "VARCHAR2", "date": "DATE", "money": "NUMBER(12,2)"},
        }.get(self.engine, {"int": "INT", "str": "VARCHAR", "date": "DATE", "money": "DECIMAL(12,2)"})
        self.drop(name)
        ddl = []
        for column, spec in columns:
            kind, _, rest = spec.partition(" ")
            base, _, size = kind.partition(":")
            sql_type = types[base] + (f"({size})" if size else "")
            ddl.append(f"{self.q(column)} {sql_type} {rest}")
        if constraint:
            ddl.append(constraint)
        self.adapter.execute(f"CREATE TABLE {self.t(name)} ({', '.join(ddl)})")
        marks = ", ".join("\x00" for _ in columns)
        names = ", ".join(self.q(c) for c, _ in columns)
        for start in range(0, len(rows), 1000):
            self.adapter.execute_many(
                f"INSERT INTO {self.t(name)} ({names}) VALUES ({marks})", rows[start : start + 1000]
            )
        self.adapter.commit()

    def fetch(self, name, columns, order):
        rows = self.adapter.query(
            f"SELECT {', '.join(self.q(c) for c in columns)} FROM {self.t(name)} "
            f"ORDER BY {', '.join(self.q(c) for c in order)}"
        )
        self.adapter.rollback()
        return rows


CUSTOMER_COLUMNS = [
    ("id", "int NOT NULL PRIMARY KEY"), ("first_name", "str:50"), ("email", "str:120 NOT NULL UNIQUE"),
    ("phone", "str:30"), ("card_number", "str:20"), ("birth_date", "date"), ("salary", "money"),
    ("note", "str:200"),
]


def customer_rows():
    return [
        (i, f"Person{i}", f"person{i}@corp.az", f"+99450{i:07d}", "4111111111111111",
         dt.date(1980, 1, 1) + dt.timedelta(days=i % 9000), Decimal("1500.50"),
         f"mail boss{i}@corp.az today")
        for i in range(1, ROWS + 1)
    ]


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    database.create("dbm_t_customers", CUSTOMER_COLUMNS, customer_rows())
    database.create(
        "dbm_t_lines",
        [("order_id", "int NOT NULL"), ("line_no", "str:8 NOT NULL"), ("last_name", "str:40")],
        [(i // 7, f"L{i % 7}", f"Surname{i}") for i in range(3000)],
        f"PRIMARY KEY ({database.q('order_id')}, {database.q('line_no')})",
    )
    database.create(
        "dbm_t_nokey", [("email", "str:120"), ("qty", "int")],
        [(f"user{i}@corp.az", i) for i in range(2500)],
    )
    yield database
    database.adapter.rollback()
    for job in JobState.unfinished():
        database.adapter.ensure_checkpoint_table()
        database.adapter.delete_checkpoints(job.job_id)
    database.adapter.close()


def plan_for(db, *names):
    """The plan the scanner proposes for the given tables."""
    result = scan(db.adapter, [db.schema])
    wanted = {db.n(n) for n in names}
    tables = {t.name: t for t in result.tables}
    plan = MaskPlan()
    for finding in result.findings:
        if finding.table in wanted:
            column = tables[finding.table].column(finding.column)
            plan.add(finding.schema, finding.table, suggest_rule(column, finding.category))
    db.adapter.rollback()
    return plan


ALL = ("dbm_t_customers", "dbm_t_lines", "dbm_t_nokey")


def options(**kw):
    return JobOptions(**{"batch_size": 700, "workers": 3, "dry_run": False, "allow_temp_key": True, **kw})


def assert_masked(db):
    rows = db.fetch("dbm_t_customers", ["id", "first_name", "email", "phone", "card_number", "birth_date",
                                        "salary", "note"], ["id"])
    assert len(rows) == ROWS
    assert not any(str(r[1]).startswith("Person") for r in rows)
    assert all(r[2].endswith("@example.com") for r in rows)
    assert len({r[2] for r in rows}) == ROWS  # unique constraint preserved
    assert all(r[3].startswith("+9945") for r in rows)
    assert all(v.is_credit_card(r[4]) and r[4] != "4111111111111111" for r in rows)
    assert not any("@corp.az" in r[7] for r in rows)
    lines = db.fetch("dbm_t_lines", ["last_name"], ["order_id", "line_no"])
    assert len(lines) == 3000 and not any(r[0].startswith("Surname") for r in lines)
    nokey = db.fetch("dbm_t_nokey", ["email", "qty"], ["qty"])
    assert len(nokey) == 2500 and all(r[0].endswith("@example.com") for r in nokey)
    assert len({r[0] for r in nokey}) == 2500
    assert not db.adapter.has_column(db.schema, db.n("dbm_t_nokey"), TEMP_KEY_COLUMN)


def test_server_info(db):
    info = db.adapter.server_info()
    assert info.version and info.user


def test_scan_finds_sensitive_columns(db):
    found = {(f.table.lower(), f.column.lower()): f.category for f in scan(db.adapter, [db.schema]).findings}
    assert found[("dbm_t_customers", "email")] == "email"
    assert found[("dbm_t_customers", "card_number")] == "credit_card"
    assert found[("dbm_t_customers", "birth_date")] == "birth_date"
    assert found[("dbm_t_customers", "salary")] == "salary"
    assert found[("dbm_t_lines", "last_name")] == "last_name"
    assert found[("dbm_t_nokey", "email")] == "email"


def test_dry_run_changes_nothing(db):
    before = db.fetch("dbm_t_customers", ["id", "email"], ["id"])
    result = ApprovedRunner(db.config, plan_for(db, *ALL), options(dry_run=True)).run()
    assert result.ok and any(t.preview for t in result.tables)
    assert db.fetch("dbm_t_customers", ["id", "email"], ["id"]) == before


def test_full_run(db):
    result = ApprovedRunner(db.config, plan_for(db, *ALL), options()).run()
    assert result.ok, [t.error for t in result.tables]
    assert_masked(db)
    assert not [j for j in JobState.unfinished()]
    assert not [c for c in db.adapter.pending_checkpoints() if c[0] == result.job_id]
    db.adapter.rollback()


class Boom(Exception):
    pass


@pytest.mark.parametrize("local_journal", [False, True], ids=["db-checkpoint", "local-journal"])
@pytest.mark.parametrize("crash", ["before_commit", "after_commit"])
def test_crash_and_resume_masks_exactly_once(db, monkeypatch, local_journal, crash):
    plan = plan_for(db, "dbm_t_customers")
    # keyed format preserving on the date-free text column shows double masking immediately
    plan.tables[0].rules = [MaskRule(db.n("first_name"), "format_preserving", {}, "first_name")]
    expected_runner = ApprovedRunner(db.config, plan, options())
    if local_journal:
        monkeypatch.setattr(
            Adapter, "ensure_checkpoint_table",
            lambda self: (_ for _ in ()).throw(PermissionError("no CREATE TABLE")),
        )
    real_commit = create_adapter(db.config).__class__.commit
    calls = {"n": 0}

    def flaky_commit(self):
        calls["n"] += 1
        if calls["n"] == 4:
            if crash == "after_commit":
                real_commit(self)
            raise Boom("connection killed")
        real_commit(self)

    monkeypatch.setattr(type(db.adapter), "commit", flaky_commit)
    first = expected_runner.run()
    assert first.tables[0].status == "failed"
    monkeypatch.setattr(type(db.adapter), "commit", real_commit)

    job = JobState.load(first.job_id)
    secret = job.read_secret()
    second = ApprovedRunner(db.config, plan, options(), resume=job).run()
    assert second.ok, second.tables[0].error

    from dbmasker.masking.methods import Masker

    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n("dbm_t_customers"))
    masker = Masker(plan.tables[0].rules[0], table.column(db.n("first_name")), secret)
    rows = db.fetch("dbm_t_customers", ["id", "first_name"], ["id"])
    assert [r[1] for r in rows] == [masker(f"Person{i}") for i in range(1, ROWS + 1)]


def test_transient_error_is_retried_automatically(db, monkeypatch):
    adapter_class = type(db.adapter)
    real_update = adapter_class.update_batch
    calls = {"n": 0}

    def flaky_update(self, *args):
        calls["n"] += 1
        if calls["n"] == 3:
            raise Boom("deadlock")
        return real_update(self, *args)

    monkeypatch.setattr(adapter_class, "update_batch", flaky_update)
    monkeypatch.setattr(adapter_class, "is_transient", lambda self, exc: isinstance(exc, Boom))
    result = ApprovedRunner(db.config, plan_for(db, "dbm_t_customers"), options()).run()
    assert result.ok and calls["n"] > 3


def test_cancel_then_resume(db):
    cancel = runner_module.threading.Event()
    plan = plan_for(db, *ALL)

    def stop_early(progress):
        if progress.status == "running" and progress.rows_done:
            cancel.set()

    first = ApprovedRunner(db.config, plan, options(), progress=stop_early, cancel=cancel).run()
    assert not first.ok
    second = ApprovedRunner(db.config, plan, options(), resume=JobState.load(first.job_id)).run()
    assert second.ok, [t.error for t in second.tables]
    assert_masked(db)


def test_preflight_blocks_unsafe_plan(db):
    table = db.n("dbm_t_customers")
    plan = MaskPlan([TablePlan(db.schema, table, [
        MaskRule(db.n("email"), "fixed", {"value": "x"}),
        MaskRule(db.n("salary"), "email"),
    ])])
    tables = db.adapter.list_tables([db.schema])
    errors = [i for i in preflight(db.adapter, tables, plan, options())[0] if i.level == "error"]
    assert len(errors) >= 2
    with pytest.raises(PreflightError):
        ApprovedRunner(db.config, plan, options()).run()


def kill_masking_sessions(db):
    """Kill, from a separate session, every other connection this tool has open."""
    if db.engine == "oracle":
        config = ConnectionConfig(
            "oracle", db.config.host, db.config.port, db.config.database, "sys",
            db.config.password, sysdba=True,
        )
    else:
        config = db.config
    with create_adapter(config) as admin:
        keep = [db.adapter]
        if db.engine == "postgresql":
            own = db.adapter.query("SELECT pg_backend_pid()")[0][0]
            db.adapter.rollback()
            admin.query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE application_name = 'dbmasker' AND datname = current_database() AND pid <> pg_backend_pid() AND pid <> \x00", (own,)
            )
        elif db.engine == "mysql":
            own = {a.query("SELECT CONNECTION_ID()")[0][0] for a in [admin, *keep]}
            for (pid,) in admin.query(
                "SELECT id FROM information_schema.processlist WHERE db = \x00", (db.config.database,)
            ):
                if pid not in own:
                    try:
                        admin.execute(f"KILL {int(pid)}")
                    except Exception as exc:
                        if exc.args[0] != 1094:  # that session has already ended by itself
                            raise
        elif db.engine == "mssql":
            own = {a.query("SELECT @@SPID")[0][0] for a in [admin, *keep]}
            admin.commit()
            admin.conn.autocommit(True)
            for (pid,) in admin.query(
                "SELECT session_id FROM sys.dm_exec_sessions WHERE program_name = 'dbmasker' "
                f"AND database_id = DB_ID('{db.config.database}')"
            ):
                if pid not in own:
                    try:
                        admin.execute(f"KILL {int(pid)}")
                    except Exception as exc:
                        if exc.args[0] != 6106:  # that session has already ended by itself
                            raise
        else:
            own = db.adapter.query("SELECT SYS_CONTEXT('USERENV','SID') FROM dual")[0][0]
            for sid, serial in admin.query(
                "SELECT sid, serial# FROM v$session WHERE module = 'dbmasker' "
                + ("AND con_id > 1 " if db.adapter.version >= 12 else "")  # no containers before 12c
                + "AND sid <> SYS_CONTEXT('USERENV','SID') AND sid <> \x00 AND username = \x00",
                (int(own), db.config.user.upper())
            ):
                try:
                    admin.execute(f"ALTER SYSTEM KILL SESSION '{int(sid)},{int(serial)}' IMMEDIATE")
                except Exception as exc:
                    # that session has already ended by itself, or is ending
                    if not any(code in str(exc) for code in ("ORA-00026", "ORA-00030", "ORA-00031")):
                        raise


def test_survives_killed_session(db):
    plan = plan_for(db, "dbm_t_customers")
    killed = []

    def kill_once(progress):
        if not killed and progress.status == "running" and progress.rows_done:
            killed.append(progress.rows_done)
            kill_masking_sessions(db)

    statuses = []

    def track(progress):
        statuses.append(progress.status)
        kill_once(progress)

    result = ApprovedRunner(db.config, plan, options(workers=1), progress=track).run()
    assert killed and "retrying" in statuses
    assert result.ok, result.tables[0].error
    rows = db.fetch("dbm_t_customers", ["email"], ["id"])
    assert len(rows) == ROWS and all(r[0].endswith("@example.com") for r in rows)


def test_types_unicode_and_timestamps(db):
    """Values must round-trip: non-ASCII text, timestamps, CHAR padding, large text, bigint keys."""
    kind = {
        "postgresql": ("BIGINT", "VARCHAR(100)", "CHAR(12)", "TIMESTAMP", "TIMESTAMP", "TEXT"),
        "mysql": ("BIGINT", "VARCHAR(100)", "CHAR(12)", "DATETIME", "DATETIME(6)", "LONGTEXT"),
        "mssql": ("BIGINT", "NVARCHAR(100)", "CHAR(12)", "DATETIME", "DATETIME2", "NVARCHAR(MAX)"),
        "oracle": ("NUMBER(19)", "NVARCHAR2(100)", "CHAR(12)", "DATE", "TIMESTAMP", "CLOB"),
    }[db.engine]
    db.drop("dbm_t_types")
    names = ["id", "full_name", "code", "born", "seen", "notes"]
    ddl = ", ".join(f"{db.q(n)} {t}{' PRIMARY KEY' if n == 'id' else ''}" for n, t in zip(names, kind, strict=True))
    db.adapter.execute(f"CREATE TABLE {db.t('dbm_t_types')} ({ddl})")
    when = dt.datetime(1990, 3, 4, 5, 6, 7)
    long_text = "Əlaqə: ilkin@corp.az " + "şəhər ğ ü ö " * 1000
    rows = [(2**40 + i, "Şəfiqə Əliyeva", "AB123", when, when.replace(microsecond=123000), long_text)
            for i in range(300)]
    db.adapter.execute_many(
        f"INSERT INTO {db.t('dbm_t_types')} ({', '.join(db.q(n) for n in names)}) "
        f"VALUES ({', '.join(chr(0) for _ in names)})", rows,
    )
    db.adapter.commit()
    schema, table = db.schema, db.n("dbm_t_types")
    plan = MaskPlan([TablePlan(schema, table, [
        MaskRule(db.n("full_name"), "full_name"),
        MaskRule(db.n("code"), "format_preserving"),
        MaskRule(db.n("born"), "date_shift", {"max_days": 10}),
        MaskRule(db.n("seen"), "date_year"),
        MaskRule(db.n("notes"), "text_scrub"),
    ])])
    result = ApprovedRunner(db.config, plan, options(batch_size=100)).run()
    assert result.ok, result.tables[0].error
    out = db.fetch("dbm_t_types", names, ["id"])
    assert len(out) == 300
    first = out[0]
    assert "Əliyeva" not in first[1]
    assert first[2].rstrip() != "AB123" and len(first[2].rstrip()) == 5
    assert first[3] != when and abs((first[3] - when).days) <= 10
    assert first[4] == dt.datetime(1990, 1, 1)
    assert "ilkin@corp.az" not in first[5] and "Əlaqə" in first[5] and "şəhər ğ ü ö" in first[5]
    db.drop("dbm_t_types")


def test_string_keys_page_without_skipping_rows(db):
    """ORDER BY and ``>`` must agree for text keys, whatever the collation or session settings."""
    prefixes = ["a-b", "ab", "a_b", "A.c", "aC", "a'd", "a b", "Ab-", "-a", "_a", "zz", "Z-z"]
    keys = [f"{p}{i:03d}" for p in prefixes for i in range(40)]
    db.create("dbm_t_strkey", [("code", "str:20 NOT NULL PRIMARY KEY"), ("email", "str:120")],
              [(k, f"u{n}@corp.az") for n, k in enumerate(keys)])
    plan = MaskPlan([TablePlan(db.schema, db.n("dbm_t_strkey"), [MaskRule(db.n("email"), "email")])])
    result = ApprovedRunner(db.config, plan, options(batch_size=7)).run()
    assert result.ok, result.tables[0].error
    assert result.tables[0].rows == len(keys)
    rows = db.fetch("dbm_t_strkey", ["email"], ["code"])
    assert len(rows) == len(keys) and all(r[0].endswith("@example.com") for r in rows)
    db.drop("dbm_t_strkey")


def test_oracle_linguistic_sort_setting_is_neutralised(db, monkeypatch):
    if db.engine != "oracle":
        pytest.skip("Oracle only")
    import oracledb

    real_connect = oracledb.connect

    def connect_with_linguistic_sort(**kwargs):
        """Like a logon trigger set up for Azerbaijani or Turkish users."""
        conn = real_connect(**kwargs)
        conn.cursor().execute("ALTER SESSION SET NLS_SORT = XAZERBAIJANI")
        return conn

    monkeypatch.setattr(oracledb, "connect", connect_with_linguistic_sort)
    test_string_keys_page_without_skipping_rows(db)
