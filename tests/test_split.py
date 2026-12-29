"""One table shared by several workers: every row is masked exactly once, whatever goes wrong."""

import os
import pickle
import signal
import threading

import pytest
from support import ApprovedRunner
from test_integration import ENGINES, Boom, Db, kill_masking_sessions, options

from dbmasker.db.base import TEMP_KEY_COLUMN
from dbmasker.engine import helpers, split
from dbmasker.engine import runner as runner_module
from dbmasker.engine.preflight import preflight
from dbmasker.engine.state import JobState
from dbmasker.masking.methods import Masker
from dbmasker.models import Column, JobOptions, MaskPlan, MaskRule, Table, TablePlan

ROWS = 6000
TABLE = "dbm_t_big"


# -- without a database -------------------------------------------------------------


class FakeKeys:
    def __init__(self, count):
        self.count = count

    def key_after(self, table, keys, last, skip):
        found = (last[0] if last else 0) + skip + 1
        return (found,) if found <= self.count else None

    def rollback(self):
        pass


@pytest.mark.parametrize("estimate", [0, 100_000, 10**9], ids=["unknown", "right", "far-too-high"])
def test_bounds_do_not_depend_on_statistics(estimate):
    table = Table("s", "t", row_estimate=estimate)
    bounds = split.find_bounds(FakeKeys(100_000), table, ["id"], 4, 1000, lambda: None)
    if estimate <= 100_000:
        assert 4 <= len(bounds) < split.MAX_RANGES
        sizes = [b[0] - a[0] for a, b in zip([(0,), *bounds], bounds, strict=False)]
        assert max(sizes) <= 2 * min(sizes)
    assert bounds == sorted(set(bounds))
    assert split.find_bounds(FakeKeys(900), Table("s", "t"), ["id"], 4, 1000, lambda: None) == []


def text(name):
    return Column(name, "varchar", "string", max_length=200)


def test_helper_processes_give_the_same_values_and_survive_a_kill():
    maskers = [
        Masker(MaskRule("a", "email", {}, "email"), text("a"), b"k" * 32),
        Masker(MaskRule("b", "last_name", {}, "last_name"), text("b"), b"k" * 32),
        Masker(MaskRule("c", "document", {"fields": [{"path": "/p", "method": "phone"}]}), text("c"), b"k" * 32),
    ]
    rows = [(f"u{i}@corp.az", f"Name{i}", f'{{"p": "+99450{i:07d}"}}') for i in range(200)]
    expected = helpers.transform(maskers, rows)
    assert helpers.transform(pickle.loads(pickle.dumps(maskers)), rows) == expected
    pool = helpers.Helpers({"t": maskers}, 2)
    try:
        assert pool.mask("t", maskers, rows) == expected  # not started: same process
        pool.start()
        assert pool.mask("t", maskers, rows) == expected
        for pid in list(pool._pool._processes):
            os.kill(pid, signal.SIGTERM)
        assert pool.mask("t", maskers, rows) == expected
    finally:
        pool.close()


# -- real databases -------------------------------------------------------------------


def split_options(**kw):
    return options(**{"batch_size": 200, "workers": 4, "split_rows": 1000, "verify": True, **kw})


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    yield database
    database.adapter.rollback()
    for job in JobState.unfinished():
        database.adapter.ensure_checkpoint_table()
        database.adapter.delete_checkpoints(job.job_id)
        job.delete()
    database.drop(TABLE)
    database.adapter.close()


KEYS = {
    "int-with-gaps": ([("id", "int NOT NULL")], lambda i: (i if i < 3000 else 10_000_000 + i * 97,), ["id"]),
    "string": ([("id", "str:40 NOT NULL")], lambda i: (f"{'aBzÄ-'[i % 4]}{'xY'[i % 2]}-{i * 7919 % 100003}",), ["id"]),
    "composite": ([("k1", "int NOT NULL"), ("k2", "str:10 NOT NULL")],
                  lambda i: (i // 900, f"L{i % 900:04d}"), ["k1", "k2"]),
}


def build(db, kind="int-with-gaps", keyed=True):
    columns, key, names = KEYS[kind]
    rows = [(*key(i), f"Person{i}", i) for i in range(ROWS)]
    constraint = f"PRIMARY KEY ({', '.join(db.q(n) for n in names)})" if keyed else ""
    db.create(TABLE, [*columns, ("name", "str:60"), ("n", "int")], rows, constraint)
    return MaskPlan([TablePlan(db.schema, db.n(TABLE),
                               [MaskRule(db.n("name"), "format_preserving", {}, "first_name")])])


def assert_masked_once(db, runner):
    """Masking twice would give another value, so comparing with one pass proves exactly once."""
    rule = runner.plan.tables[0].rules[0]
    column = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n(TABLE)).column(rule.column)
    masker = Masker(rule, column, runner.secret)
    rows = db.fetch(TABLE, ["n", "name"], ["n"])
    assert len(rows) == ROWS
    wrong = [r for r in rows if r[1] != masker(f"Person{int(r[0])}")]
    assert not wrong, wrong[:3]


def ranges_of(result):
    return "ranges shared" in result.tables[0].strategy


@pytest.mark.parametrize("kind", list(KEYS))
def test_split_table_is_masked_once(db, kind):
    runner = ApprovedRunner(db.config, build(db, kind), split_options())
    result = runner.run()
    assert result.ok, (result.tables[0].error, result.checks)
    assert ranges_of(result) and result.tables[0].rows == ROWS
    assert_masked_once(db, runner)
    job = JobState.load(result.job_id)
    assert "ranges" not in job.tables[runner.plan.tables[0].full_name]  # key values are not kept
    assert not [c for c in db.adapter.pending_checkpoints() if c[0] == result.job_id]
    db.adapter.rollback()


def test_split_with_a_temporary_key(db):
    if not db.adapter.supports_temp_key:
        pytest.skip("this engine streams row ids instead")
    runner = ApprovedRunner(db.config, build(db, keyed=False), split_options())
    result = runner.run()
    assert result.ok and ranges_of(result), result.tables[0].error
    assert_masked_once(db, runner)
    assert not db.adapter.has_column(db.schema, db.n(TABLE), TEMP_KEY_COLUMN)


@pytest.mark.parametrize("local_journal", [False, True], ids=["db-checkpoint", "local-journal"])
@pytest.mark.parametrize("crash", ["before_commit", "after_commit"])
def test_crash_in_several_ranges_then_resume(db, monkeypatch, local_journal, crash):
    plan = build(db)
    if local_journal:
        monkeypatch.setattr(ApprovedRunner, "_setup_checkpoints", lambda self, a, i: False)
    adapter_class, lock, calls = type(db.adapter), threading.Lock(), {"n": 0}
    real = adapter_class.commit

    def commit(self):
        if not threading.current_thread().name.startswith("range"):
            return real(self)
        with lock:
            calls["n"] += 1
            dead = calls["n"] > 9  # from here on every connection is gone
            last = calls["n"] <= 12
        if not dead:
            return real(self)
        if crash == "after_commit" and last:
            real(self)
        raise Boom("server went away")

    with monkeypatch.context() as patch:
        patch.setattr(adapter_class, "commit", commit)
        first = ApprovedRunner(db.config, plan, split_options()).run()
    assert first.tables[0].status == "failed" and first.tables[0].error == "Boom"
    assert 0 < first.tables[0].rows < ROWS

    adapter = db.adapter
    if not local_journal:
        issues, _ = preflight(adapter, adapter.list_tables([db.schema]), plan, split_options())
        assert any("unfinished job" in i.message and i.level == "error" for i in issues)
    job = JobState.load(first.job_id)
    # the ranges are fixed by the first run: other settings must not move them
    second = ApprovedRunner(db.config, plan, split_options(workers=2, split_rows=0), resume=job)
    result = second.run()
    assert result.ok, (result.tables[0].error, result.checks)
    assert result.tables[0].rows == ROWS
    assert_masked_once(db, second)


def test_cancel_and_resume(db):
    plan, stop = build(db), threading.Event()

    def progress(p):
        if p.rows_done > 1000:
            stop.set()

    first = ApprovedRunner(db.config, plan, split_options(), progress=progress, cancel=stop).run()
    assert first.tables[0].status == "cancelled" and 0 < first.tables[0].rows < ROWS
    second = ApprovedRunner(db.config, plan, split_options(), resume=JobState.load(first.job_id))
    assert second.run().ok
    assert_masked_once(db, second)


def test_killed_sessions_are_replaced(db):
    plan, killed, statuses, lock = build(db), [], [], threading.Lock()

    def progress(p):
        statuses.append(p.status)
        if p.rows_done > 600 and lock.acquire(blocking=False) and not killed:
            killed.append(p.rows_done)
            kill_masking_sessions(db)

    runner = ApprovedRunner(db.config, plan, split_options(), progress=progress)
    result = runner.run()
    assert killed and "retrying" in statuses
    assert result.ok, (result.tables[0].error, result.checks)
    assert_masked_once(db, runner)


def test_job_started_unsplit_stays_unsplit(db, monkeypatch):
    plan = build(db)
    real = runner_module.JobRunner._commit
    calls = {"n": 0}

    def commit(self, *args):
        real(self, *args)
        calls["n"] += 1
        if calls["n"] == 3:
            raise Boom("crash")

    with monkeypatch.context() as patch:
        patch.setattr(runner_module.JobRunner, "_commit", commit)
        first = ApprovedRunner(db.config, plan, split_options(split_rows=0)).run()
    assert not first.ok
    second = ApprovedRunner(db.config, plan, split_options(), resume=JobState.load(first.job_id))
    result = second.run()
    assert result.ok and not ranges_of(result)
    assert_masked_once(db, second)


def test_small_tables_are_not_split(db):
    plan = build(db)
    result = ApprovedRunner(db.config, plan, split_options(split_rows=JobOptions().split_rows)).run()
    assert result.ok and not ranges_of(result)
